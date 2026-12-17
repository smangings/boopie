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

use super::config::{
    Action, Credential, Permission, Service, Tool, TrustConfig, method_ok, path_matches,
};
use super::sessions::{Grant, Session};

/// Hash the resolved definition, not the input JSON or the credential value.
/// Struct fields have fixed order; tool, method and rule lists retain their order.
pub(super) fn basis(service: &Service) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(service).expect("service has only JSON-compatible fields");
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    pub service: String,
    pub scheme: String,
    pub host: String,
    pub credential: Credential,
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
#[derive(Clone, Copy)]
pub(crate) struct Query<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub now: u64,
    /// Set once a person has allowed a held request, so the same permission
    /// does not hold it again. Block, never, and the rate limit still apply.
    pub approved: bool,
    /// Set when an approval window covers this call. Like `approved`, but
    /// only for a hold that comes from a permission (steps 5 and 8): an
    /// approval rule still asks every time.
    pub standing: bool,
}

pub(crate) fn evaluate(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: &Rates,
) -> Verdict {
    decide(config, session, query, Some(rates)).0
}

/// Which step of the order above decided a call, and what it matched.
/// `reason` is one word per way a step can decide; see the README.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Why {
    pub step: u8,
    pub reason: &'static str,
    pub service: Option<String>,
    pub rule: Option<String>,
    pub tools: Vec<String>,
    pub permission: Option<Permission>,
}

impl Why {
    fn at(mut self, step: u8, reason: &'static str) -> Self {
        self.step = step;
        self.reason = reason;
        self
    }

    fn rule(mut self, name: &str) -> Self {
        self.rule = Some(name.to_string());
        self
    }

    fn permission(mut self, permission: Permission) -> Self {
        self.permission = Some(permission);
        self
    }
}

/// [`evaluate`], plus the step that decided. `boopie check` reads the
/// second half; the proxy uses only the verdict. One body, so the two
/// cannot disagree. Only the pre-send check omits rates: the call already
/// consumed its slot, which may have been the last one.
pub(crate) fn decide(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: Option<&Rates>,
) -> (Verdict, Why) {
    let Query {
        method,
        host,
        path,
        now,
        approved,
        standing,
    } = query;
    let why = Why {
        step: 1,
        reason: "session_ended",
        service: None,
        rule: None,
        tools: Vec::new(),
        permission: None,
    };
    if !session.is_open(now) {
        return (deny(403, "session ended"), why);
    }
    let Some(vault) = config.vault(&session.vault) else {
        return (deny(403, "session ended"), why);
    };
    let Some(host) = super::config::canonical_host(host).ok() else {
        return (
            deny(403, "no service for this host"),
            why.at(1, "no_service"),
        );
    };
    let Some(service) = vault.services.iter().find(|s| s.host == host) else {
        return (
            deny(403, "no service for this host"),
            why.at(1, "no_service"),
        );
    };
    let mut why = why;
    why.service = Some(service.name.clone());
    if !session.services.iter().any(|name| name == &service.name) {
        return (
            deny(403, "session does not include this service"),
            why.at(1, "service_not_in_session"),
        );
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
        return (
            deny(403, format!("blocked by {}", rule.name)),
            why.at(2, "block_rule").rule(&rule.name),
        );
    }

    let tools = matching_tools(service, method, path);
    why.tools = tools.iter().map(|tool| tool.name.clone()).collect();
    let configured = configured_permission(service, &tools);
    let granted = grant_permission(session, service, &tools);
    let floor = stale_floor(session, service);
    if granted == Some(Permission::Never) || floor == Some(Permission::Never) {
        return (
            deny(403, "permission is never"),
            why.at(3, "grant_never").permission(Permission::Never),
        );
    }

    if let Some(rates) = rates
        && let Some(limit) = rates.over_limit(&vault.name, &matched_rates(&matched), now)
    {
        let why = why.at(4, "rate_limit").rule(&limit.rule);
        return (Verdict::RateLimited(limit), why);
    }

    // A whole-service grant can restrict an allow rule, but cannot open
    // paths outside the configured tools. A stale floor never substitutes
    // for the configured permission, even after a person approves the call.
    let unmatched = tools.is_empty() && !service.tools.is_empty();
    let replacement = granted.filter(|_| !unmatched);
    let perm = replacement.unwrap_or(configured);
    let allow = matched
        .iter()
        .find(|rule| matches!(rule.action, Action::Allow));
    let injection = injection_for(service);
    if !approved
        && !standing
        && (granted == Some(Permission::Approval) || floor == Some(Permission::Approval))
        && (perm != Permission::Never || allow.is_some())
    {
        return (
            Verdict::Hold(injection),
            why.at(5, "grant_approval").permission(Permission::Approval),
        );
    }
    if !approved
        && let Some(rule) = matched
            .iter()
            .find(|rule| matches!(rule.action, Action::Approval))
    {
        return (
            Verdict::Hold(injection),
            why.at(6, "approval_rule").rule(&rule.name),
        );
    }
    if let Some(rule) = allow {
        return (
            Verdict::Forward(injection),
            why.at(7, "allow_rule").rule(&rule.name),
        );
    }
    let source = if replacement.is_some() {
        "grant"
    } else if !tools.is_empty() {
        "tool_permission"
    } else if !service.tools.is_empty() {
        "no_matching_tool"
    } else {
        "service_permission"
    };
    let why = why.at(8, source).permission(perm);
    if perm == Permission::Never {
        return (deny(403, "permission is never"), why);
    }
    if !approved && !standing && perm == Permission::Approval {
        return (Verdict::Hold(injection), why);
    }
    (Verdict::Forward(injection), why)
}

/// What one standing approval covers: a service and one of its tools, or
/// the whole service when it has no tools. An approval window is keyed by
/// this and the session, and "approve and remember" grants always to it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub service: String,
    pub tool: Option<String>,
}

impl Target {
    /// `service` or `service/tool`, as the admin page and CLI write it.
    pub fn label(&self) -> String {
        match &self.tool {
            Some(tool) => format!("{}/{tool}", self.service),
            None => self.service.clone(),
        }
    }

    pub(super) fn basis(&self, config: &TrustConfig, session: &Session) -> Option<String> {
        if !session.services.contains(&self.service) || !self.fits(config, &session.vault) {
            return None;
        }
        config
            .service(&session.vault, &self.service)
            .map(|s| s.basis.clone())
    }

    /// The target still names a service in the vault, and the right kind
    /// of tool: none when the service has no tools, else one it has.
    pub fn fits(&self, config: &TrustConfig, vault: &str) -> bool {
        let Some(service) = config.service(vault, &self.service) else {
            return false;
        };
        match &self.tool {
            None => service.tools.is_empty(),
            Some(tool) => service.tools.iter().any(|t| t.name == *tool),
        }
    }
}

/// The target a held call maps to, when it maps to exactly one: its service
/// has no tools, or exactly one tool matched. A call several tools match,
/// or none, can only be approved once.
pub(crate) fn hold_target(config: &TrustConfig, session: &Session, why: &Why) -> Option<Target> {
    let name = why.service.as_ref()?;
    let service = config.service(&session.vault, name)?;
    let tool = if service.tools.is_empty() {
        None
    } else if let [one] = why.tools.as_slice() {
        Some(one.clone())
    } else {
        return None;
    };
    Some(Target {
        service: name.clone(),
        tool,
    })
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

/// The old tool name no longer tells us which paths it restricted. Until
/// explicitly reset or revoked, its restriction follows the entire service.
fn stale_floor(session: &Session, service: &Service) -> Option<Permission> {
    session
        .grants
        .iter()
        .filter(|grant| grant.service == service.name && !grant.bound_to(service))
        .map(|grant| grant.permission)
        .filter(|&permission| permission != Permission::Always)
        .reduce(Permission::stricter)
}

/// A grant that covers the match. When several tools match, an uncovered tool
/// keeps the configured permission (so one tool's allow cannot loosen another),
/// unless some covered tool is never, which still revokes the call.
fn grant_permission(session: &Session, service: &Service, tools: &[&Tool]) -> Option<Permission> {
    let whole = bound_grant(session, service, None);
    if tools.is_empty() {
        return whole.map(|g| g.permission);
    }
    let mut acc: Option<Permission> = None;
    let mut uncovered = false;
    for tool in tools {
        if let Some(grant) = bound_grant(session, service, Some(&tool.name)).or(whole) {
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

/// The permission this session lists for a whole service, or for one of its
/// tools, before rules apply. Only a bound grant replaces the configured
/// value. An older restriction can only tighten the result.
pub(crate) fn listed_permission(
    session: &Session,
    service: &Service,
    tool: Option<&Tool>,
) -> Permission {
    let permission = tool
        .and_then(|t| bound_grant(session, service, Some(&t.name)))
        .or_else(|| bound_grant(session, service, None))
        .map_or_else(
            || tool.map_or(service.permission, |t| t.permission),
            |g| g.permission,
        );
    stale_floor(session, service).map_or(permission, |floor| floor.stricter(permission))
}

fn bound_grant<'a>(
    session: &'a Session,
    service: &Service,
    tool: Option<&str>,
) -> Option<&'a Grant> {
    session
        .grants
        .iter()
        .find(|g| g.tool.as_deref() == tool && g.bound_to(service))
}

fn injection_for(service: &Service) -> Injection {
    Injection {
        service: service.name.clone(),
        scheme: service.scheme.clone(),
        host: service.host.clone(),
        credential: service.credential.clone(),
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

    fn open_session(services: &[&str], mut grants: Vec<Grant>) -> Session {
        let cfg = example();
        for grant in &mut grants {
            grant.basis = Some(
                cfg.service("agents", &grant.service)
                    .expect("service")
                    .basis
                    .clone(),
            );
        }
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
            standing: false,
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
                standing: false,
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
        let basis = Some(
            example()
                .service("agents", "example-api")
                .expect("service")
                .basis
                .clone(),
        );
        session.grants.push(Grant {
            basis: basis.clone(),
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
            basis: basis.clone(),
            service: "example-api".into(),
            tool: Some("read".into()),
            permission: Permission::Never,
        });
        assert!(matches!(
            eval(&session, "GET", "/v1/items", &rates, false),
            Verdict::Deny { ref message, .. } if message == "permission is never"
        ));
        session.grants.push(Grant {
            basis,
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
                standing: false,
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
                basis: None,
            }],
        );
        let verdict = evaluate(&cfg, &watched, at("GET", "/health", 1_500_000), &rates);
        assert!(matches!(verdict, Verdict::Hold(_)));
        let mut allowed = at("GET", "/health", 1_500_000);
        allowed.approved = true;
        let verdict = evaluate(&cfg, &watched, allowed, &rates);
        assert!(matches!(verdict, Verdict::Forward(_)));
    }

    fn why(cfg: &TrustConfig, session: &Session, method: &str, path: &str, rates: &Rates) -> Why {
        let (verdict, why) = decide(cfg, session, at(method, path, 1_500_000), Some(rates));
        assert_eq!(
            verdict,
            evaluate(cfg, session, at(method, path, 1_500_000), rates)
        );
        why
    }

    #[test]
    fn decide_names_the_step_and_rule_for_each_outcome() {
        let mut cfg = example();
        cfg.vaults[0].services[0]
            .rules
            .push(super::super::config::Rule {
                name: "health".into(),
                methods: vec!["GET".into()],
                path: "/health".into(),
                action: Action::Allow,
            });
        cfg.vaults[0].services[0]
            .rules
            .push(super::super::config::Rule {
                name: "hold-exports".into(),
                methods: vec!["GET".into()],
                path: "/v1/export".into(),
                action: Action::Approval,
            });
        let rates = Rates::default();
        let session = open_session(&["example-api"], vec![]);

        let w = why(&cfg, &session, "GET", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (8, "tool_permission"));
        assert_eq!(w.tools, vec!["read".to_string()]);
        assert_eq!(w.permission, Some(Permission::Always));
        assert_eq!(w.service.as_deref(), Some("example-api"));

        let w = why(&cfg, &session, "GET", "/admin/root", &rates);
        assert_eq!((w.step, w.reason), (2, "block_rule"));
        assert_eq!(w.rule.as_deref(), Some("no-admin"));

        let w = why(&cfg, &session, "GET", "/v1/export", &rates);
        assert_eq!((w.step, w.reason), (6, "approval_rule"));
        assert_eq!(w.rule.as_deref(), Some("hold-exports"));

        let w = why(&cfg, &session, "GET", "/health", &rates);
        assert_eq!((w.step, w.reason), (7, "allow_rule"));
        assert_eq!(w.rule.as_deref(), Some("health"));

        let w = why(&cfg, &session, "GET", "/other", &rates);
        assert_eq!((w.step, w.reason), (8, "no_matching_tool"));
        assert_eq!(w.permission, Some(Permission::Never));

        let never = open_session(
            &["example-api"],
            vec![Grant {
                service: "example-api".into(),
                tool: Some("read".into()),
                permission: Permission::Never,
                basis: None,
            }],
        );
        let w = why(&cfg, &never, "GET", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (3, "grant_never"));

        let watched = open_session(
            &["example-api"],
            vec![Grant {
                service: "example-api".into(),
                tool: None,
                permission: Permission::Approval,
                basis: None,
            }],
        );
        let w = why(&cfg, &watched, "GET", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (5, "grant_approval"));

        let opened = open_session(
            &["example-api"],
            vec![Grant {
                service: "example-api".into(),
                tool: Some("write".into()),
                permission: Permission::Always,
                basis: None,
            }],
        );
        let w = why(&cfg, &opened, "POST", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (8, "grant"));
        assert_eq!(w.permission, Some(Permission::Always));

        let mut spent = Rates::default();
        let rules = rate_rules(&cfg, &session, "POST", "api.example.com", "/v1/items");
        for _ in 0..30 {
            assert!(spent.commit("agents", &rules, 1_500_000).is_none());
        }
        let w = why(&cfg, &session, "POST", "/v1/items", &spent);
        assert_eq!((w.step, w.reason), (4, "rate_limit"));
        assert_eq!(w.rule.as_deref(), Some("writes-per-minute"));

        let outside = open_session(&[], vec![]);
        let w = why(&cfg, &outside, "GET", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (1, "service_not_in_session"));
        let (_, w) = decide(
            &cfg,
            &session,
            Query {
                method: "GET",
                host: "other.example",
                path: "/",
                now: 1_500_000,
                approved: false,
                standing: false,
            },
            Some(&rates),
        );
        assert_eq!((w.step, w.reason), (1, "no_service"));
        let mut ended = open_session(&["example-api"], vec![]);
        ended.stopped = true;
        let w = why(&cfg, &ended, "GET", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (1, "session_ended"));
    }

    #[test]
    fn listed_permission_follows_grants() {
        let cfg = example();
        let service = &cfg.vaults[0].services[0];
        let write = service
            .tools
            .iter()
            .find(|t| t.name == "write")
            .expect("tool");
        let plain = open_session(&["example-api"], vec![]);
        assert_eq!(
            listed_permission(&plain, service, None),
            Permission::Approval
        );
        assert_eq!(
            listed_permission(&plain, service, Some(write)),
            Permission::Approval
        );
        let granted = open_session(
            &["example-api"],
            vec![
                Grant {
                    service: "example-api".into(),
                    tool: None,
                    permission: Permission::Always,
                    basis: None,
                },
                Grant {
                    basis: None,
                    service: "example-api".into(),
                    tool: Some("write".into()),
                    permission: Permission::Never,
                },
            ],
        );
        assert_eq!(
            listed_permission(&granted, service, None),
            Permission::Always
        );
        assert_eq!(
            listed_permission(&granted, service, Some(write)),
            Permission::Never
        );
    }
}
