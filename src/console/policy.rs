//! Decides one proxied request.
//!
//! Order, first match wins:
//! 1. The session is open, its vault has the host, and the session lists that service.
//! 2. A block rule denies. A grant cannot override it.
//! 3. A session grant of never denies.
//! 4. A matching rate limit that is already spent denies, before anyone is asked.
//! 5. A session grant of approval holds the request.
//! 6. An approval rule holds it, even when a grant says always.
//! 7. An allow rule forwards, even when the service permission is approval.
//! 8. Otherwise the effective permission decides: never denies, approval holds,
//!    always forwards.
//!
//! The rate counter is the vault's, one per rule, shared by every session.

use std::collections::HashMap;

use super::config::{Action, Permission, Service, Tool, TrustConfig, method_ok, path_matches};
use super::sessions::{Grant, Session};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    pub service: String,
    pub scheme: String,
    pub host: String,
    pub header: String,
    pub prefix: String,
    pub value_file: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateDeny {
    pub rule: String,
    pub retry_after: u64,
    pub max_requests: u64,
    pub window_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Forward(Injection),
    Hold(Injection),
    Deny { status: u16, message: String },
    RateLimited(RateDeny),
}

#[derive(Default)]
pub struct Rates {
    hits: HashMap<String, Hit>,
}

struct Hit {
    window_id: u64,
    window_secs: u64,
    count: u64,
}

pub(crate) struct MatchedRate<'a> {
    name: &'a str,
    max_requests: u64,
    window_secs: u64,
}

impl Rates {
    pub(crate) fn over_limit(
        &self,
        vault: &str,
        rules: &[MatchedRate<'_>],
        now: u64,
    ) -> Option<RateDeny> {
        for rule in rules {
            let key = rate_key(vault, rule.name, rule.window_secs);
            if let Some(hit) = self.hits.get(&key) {
                let window = now / rule.window_secs.max(1);
                if hit.window_id == window && hit.count >= rule.max_requests {
                    return Some(rate_deny(rule, now));
                }
            }
        }
        None
    }

    /// Count this forward against every matching rate rule. `Some` means the
    /// request that crossed the limit is itself refused.
    pub(crate) fn commit(
        &mut self,
        vault: &str,
        rules: &[MatchedRate<'_>],
        now: u64,
    ) -> Option<RateDeny> {
        let mut blocked = None;
        for rule in rules {
            let key = rate_key(vault, rule.name, rule.window_secs);
            let window = now / rule.window_secs.max(1);
            let hit = self.hits.entry(key).or_insert(Hit {
                window_id: window,
                window_secs: rule.window_secs,
                count: 0,
            });
            if hit.window_id != window {
                hit.window_id = window;
                hit.window_secs = rule.window_secs;
                hit.count = 0;
            }
            hit.count = hit.count.saturating_add(1);
            if hit.count > rule.max_requests && blocked.is_none() {
                blocked = Some(rate_deny(rule, now));
            }
        }
        blocked
    }

    pub(crate) fn prune(&mut self, now: u64) {
        self.hits.retain(|_, hit| {
            let current = now / hit.window_secs.max(1);
            hit.window_id >= current.saturating_sub(1)
        });
    }
}

fn rate_key(vault: &str, rule: &str, window_secs: u64) -> String {
    format!("{vault}\t{rule}\t{window_secs}")
}

fn rate_deny(rule: &MatchedRate<'_>, now: u64) -> RateDeny {
    let window = now / rule.window_secs.max(1);
    let window_end = window.saturating_add(1).saturating_mul(rule.window_secs);
    RateDeny {
        rule: rule.name.to_string(),
        retry_after: window_end.saturating_sub(now).max(1),
        max_requests: rule.max_requests,
        window_secs: rule.window_secs,
    }
}

pub fn window_name(secs: u64) -> &'static str {
    match secs {
        60 => "minute",
        3600 => "hour",
        86400 => "day",
        _ => "window",
    }
}

/// One proxy call, as the policy engine sees it.
pub(crate) struct Query<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub now: u64,
    /// Set once a person has allowed a held request, so the same permission
    /// does not hold it again. Block, never, and the rate limit still apply.
    pub approved: bool,
}

pub(crate) fn evaluate(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: &Rates,
) -> Verdict {
    let Query {
        method,
        host,
        path,
        now,
        approved,
    } = query;
    if !session.is_open(now) {
        return deny(403, "session ended");
    }
    let Some(vault) = config.vault(&session.vault) else {
        return deny(403, "session ended");
    };
    let Some(host) = super::config::canonical_host(host).ok() else {
        return deny(403, "no service for this host");
    };
    let Some(service) = vault.services.iter().find(|s| s.host == host) else {
        return deny(403, "no service for this host");
    };
    if !session.services.iter().any(|name| name == &service.name) {
        return deny(403, "session does not include this service");
    }

    let matched: Vec<&super::config::Rule> = service
        .rules
        .iter()
        .filter(|rule| method_ok(&rule.methods, method) && path_matches(&rule.path, path))
        .collect();
    if let Some(rule) = matched
        .iter()
        .find(|rule| matches!(rule.action, Action::Block))
    {
        return deny(403, format!("blocked by {}", rule.name));
    }

    let tools = matching_tools(service, method, path);
    let configured = configured_permission(service, &tools);
    let granted = grant_permission(session, service, &tools);
    if granted == Some(Permission::Never) {
        return deny(403, "permission is never");
    }

    let rate_rules = matched_rates(&matched);
    if let Some(limit) = rates.over_limit(&vault.name, &rate_rules, now) {
        return Verdict::RateLimited(limit);
    }

    let injection = injection_for(service);
    if !approved && granted == Some(Permission::Approval) {
        return Verdict::Hold(injection);
    }
    if !approved
        && matched
            .iter()
            .any(|rule| matches!(rule.action, Action::Approval))
    {
        return Verdict::Hold(injection);
    }
    if matched
        .iter()
        .any(|rule| matches!(rule.action, Action::Allow))
    {
        return Verdict::Forward(injection);
    }
    let perm = granted.unwrap_or(configured);
    if perm == Permission::Never {
        return deny(403, "permission is never");
    }
    if !approved && perm == Permission::Approval {
        return Verdict::Hold(injection);
    }
    Verdict::Forward(injection)
}

/// Rate rules that matched this request, for [`Rates::commit`] after a forward.
pub(crate) fn rate_rules<'a>(
    config: &'a TrustConfig,
    session: &Session,
    method: &str,
    host: &str,
    path: &str,
) -> Vec<MatchedRate<'a>> {
    let Some(vault) = config.vault(&session.vault) else {
        return Vec::new();
    };
    let Ok(host) = super::config::canonical_host(host) else {
        return Vec::new();
    };
    let Some(service) = vault.services.iter().find(|s| s.host == host) else {
        return Vec::new();
    };
    let matched: Vec<_> = service
        .rules
        .iter()
        .filter(|rule| method_ok(&rule.methods, method) && path_matches(&rule.path, path))
        .collect();
    matched_rates(&matched)
}

fn matched_rates<'a>(matched: &[&'a super::config::Rule]) -> Vec<MatchedRate<'a>> {
    matched
        .iter()
        .filter_map(|rule| match rule.action {
            Action::RateLimit {
                max_requests,
                window_secs,
            } => Some(MatchedRate {
                name: &rule.name,
                max_requests,
                window_secs,
            }),
            _ => None,
        })
        .collect()
}

fn matching_tools<'a>(service: &'a Service, method: &str, path: &str) -> Vec<&'a Tool> {
    service
        .tools
        .iter()
        .filter(|tool| method_ok(&tool.methods, method) && path_matches(&tool.path, path))
        .collect()
}

fn configured_permission(service: &Service, tools: &[&Tool]) -> Permission {
    if tools.is_empty() {
        if service.tools.is_empty() {
            service.permission
        } else {
            Permission::Never
        }
    } else {
        tools
            .iter()
            .map(|tool| tool.permission)
            .reduce(Permission::stricter)
            .unwrap_or(Permission::Never)
    }
}

/// A grant that covers the match. When several tools match, an uncovered tool
/// keeps the configured permission (so one tool's allow cannot loosen another),
/// unless some covered tool is never, which still revokes the call.
fn grant_permission(session: &Session, service: &Service, tools: &[&Tool]) -> Option<Permission> {
    let whole = session
        .grants
        .iter()
        .find(|g| g.service == service.name && g.tool.is_none());
    if tools.is_empty() {
        return whole.map(|g| g.permission);
    }
    let mut acc: Option<Permission> = None;
    let mut uncovered = false;
    for tool in tools {
        if let Some(grant) = tool_grant(&session.grants, &service.name, &tool.name).or(whole) {
            acc = Some(match acc {
                None => grant.permission,
                Some(prev) => prev.stricter(grant.permission),
            });
        } else {
            uncovered = true;
        }
    }
    if acc == Some(Permission::Never) {
        return Some(Permission::Never);
    }
    if uncovered {
        return None;
    }
    acc
}

fn tool_grant<'a>(grants: &'a [Grant], service: &str, tool: &str) -> Option<&'a Grant> {
    grants
        .iter()
        .find(|g| g.service == service && g.tool.as_deref() == Some(tool))
}

fn injection_for(service: &Service) -> Injection {
    Injection {
        service: service.name.clone(),
        scheme: service.scheme.clone(),
        host: service.host.clone(),
        header: service.credential.header.clone(),
        prefix: service.credential.prefix.clone(),
        value_file: service.credential.value_file.clone(),
    }
}

fn deny(status: u16, message: impl Into<String>) -> Verdict {
    Verdict::Deny {
        status,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> TrustConfig {
        TrustConfig::parse(include_bytes!("../../examples/trust.json")).expect("example")
    }

    fn open_session(services: &[&str], grants: Vec<Grant>) -> Session {
        Session {
            id: "a".repeat(32),
            token_hash: "b".repeat(64),
            label: "agent".into(),
            started_by: "a@example.com".into(),
            vault: "agents".into(),
            services: services.iter().map(|s| (*s).to_string()).collect(),
            grants,
            ends_unix: 2_000_000,
            stopped: false,
            closed_unix: None,
            created_unix: 1_000,
        }
    }

    fn at<'a>(method: &'a str, path: &'a str, now: u64) -> Query<'a> {
        Query {
            method,
            host: "api.example.com",
            path,
            now,
            approved: false,
        }
    }

    fn eval(session: &Session, method: &str, path: &str, rates: &Rates, approved: bool) -> Verdict {
        evaluate(
            &example(),
            session,
            Query {
                method,
                host: "api.example.com",
                path,
                now: 1_500_000,
                approved,
            },
            rates,
        )
    }

    #[test]
    fn example_tools_and_block_rule() {
        let session = open_session(&["example-api"], vec![]);
        let rates = Rates::default();
        assert!(matches!(
            eval(&session, "GET", "/v1/items", &rates, false),
            Verdict::Forward(_)
        ));
        assert!(matches!(
            eval(&session, "POST", "/v1/items", &rates, false),
            Verdict::Hold(_)
        ));
        assert!(matches!(
            eval(&session, "GET", "/admin/root", &rates, false),
            Verdict::Deny { ref message, .. } if message == "blocked by no-admin"
        ));
        assert!(matches!(
            eval(&session, "GET", "/other", &rates, false),
            Verdict::Deny { ref message, .. } if message == "permission is never"
        ));
    }

    #[test]
    fn grants_change_the_session_and_cannot_beat_a_block() {
        let mut session = open_session(&["example-api"], vec![]);
        session.grants.push(Grant {
            service: "example-api".into(),
            tool: Some("write".into()),
            permission: Permission::Always,
        });
        let rates = Rates::default();
        assert!(matches!(
            eval(&session, "POST", "/v1/items", &rates, false),
            Verdict::Forward(_)
        ));
        session.grants.push(Grant {
            service: "example-api".into(),
            tool: Some("read".into()),
            permission: Permission::Never,
        });
        assert!(matches!(
            eval(&session, "GET", "/v1/items", &rates, false),
            Verdict::Deny { ref message, .. } if message == "permission is never"
        ));
        session.grants.push(Grant {
            service: "example-api".into(),
            tool: None,
            permission: Permission::Always,
        });
        assert!(matches!(
            eval(&session, "DELETE", "/admin/root", &rates, false),
            Verdict::Deny { ref message, .. } if message == "blocked by no-admin"
        ));
    }

    #[test]
    fn unknown_host_missing_service_and_ended_session_are_refused() {
        let session = open_session(&[], vec![]);
        let rates = Rates::default();
        let verdict = evaluate(
            &example(),
            &session,
            Query {
                method: "GET",
                host: "other.example",
                path: "/",
                now: 1_500_000,
                approved: false,
            },
            &rates,
        );
        assert!(
            matches!(verdict, Verdict::Deny { ref message, .. } if message == "no service for this host")
        );
        let member = open_session(&[], vec![]);
        assert!(matches!(
            eval(&member, "GET", "/v1/items", &rates, false),
            Verdict::Deny { ref message, .. } if message == "session does not include this service"
        ));
        let mut ended = open_session(&["example-api"], vec![]);
        ended.stopped = true;
        assert!(matches!(
            eval(&ended, "GET", "/v1/items", &rates, false),
            Verdict::Deny { ref message, .. } if message == "session ended"
        ));
    }

    #[test]
    fn rate_limit_is_per_vault_and_blocks_before_approval() {
        let cfg = example();
        let session = open_session(&["example-api"], vec![]);
        let mut rates = Rates::default();
        let rules = rate_rules(&cfg, &session, "POST", "api.example.com", "/v1/items");
        let now = 1_500_000;
        for _ in 0..30 {
            assert!(rates.commit("agents", &rules, now).is_none());
        }
        assert!(matches!(
            evaluate(&cfg, &session, at("POST", "/v1/items", now), &rates),
            Verdict::RateLimited(_)
        ));
        let other = open_session(&["example-api"], vec![]);
        assert!(matches!(
            evaluate(&cfg, &other, at("POST", "/v1/items", now), &rates),
            Verdict::RateLimited(_)
        ));
        assert!(matches!(
            evaluate(&cfg, &session, at("GET", "/v1/items", now), &rates),
            Verdict::Forward(_)
        ));
    }

    #[test]
    fn an_allow_rule_skips_service_approval_but_not_a_grant_of_approval() {
        let mut cfg = example();
        cfg.vaults[0].services[0]
            .rules
            .push(super::super::config::Rule {
                name: "health".into(),
                methods: vec!["GET".into()],
                path: "/health".into(),
                action: Action::Allow,
            });
        let session = open_session(&["example-api"], vec![]);
        let rates = Rates::default();
        let verdict = evaluate(&cfg, &session, at("GET", "/health", 1_500_000), &rates);
        assert!(matches!(verdict, Verdict::Forward(_)));
        let watched = open_session(
            &["example-api"],
            vec![Grant {
                service: "example-api".into(),
                tool: None,
                permission: Permission::Approval,
            }],
        );
        let verdict = evaluate(&cfg, &watched, at("GET", "/health", 1_500_000), &rates);
        assert!(matches!(verdict, Verdict::Hold(_)));
        let mut allowed = at("GET", "/health", 1_500_000);
        allowed.approved = true;
        let verdict = evaluate(&cfg, &watched, allowed, &rates);
        assert!(matches!(verdict, Verdict::Forward(_)));
    }
}
