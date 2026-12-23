//! Decides one proxied request.
//!
//! Order, first match wins:
//! 1. The session is open, its vault has the host, and the session lists that service.
//!    A canary always denies here, before rules, grants, or approval windows.
//! 2. An unevaluable body predicate or a block rule denies. A grant cannot override it.
//! 3. A session grant of never denies.
//! 4. A matching rate limit that is already spent denies, before anyone is asked.
//! 5. Two-person services hold every otherwise allowed call. A session
//!    grant of approval also holds the request.
//! 6. An approval rule holds it, even when a grant says always.
//! 7. An allow rule forwards, even when the service permission is approval.
//! 8. Otherwise the effective permission decides: never denies, approval holds,
//!    always forwards.
//!
//! Steps 2, 4 and 6 look at global rules, then the vault's, then the
//! service's, and name the first that matches. Only a service rule can
//! allow, so step 7 has one scope.
//!
//! Rate rules share counts across the sessions they cover: global across
//! vaults, vault within one vault, service within one service. MCP connections
//! use the same scopes but never draw from the request counter.

use std::collections::HashMap;

use super::body::{Evidence, Input};
use super::config::{
    Action, Credential, Permission, Rule, RuleScope, Service, Tool, TrustConfig, Vault, method_ok,
    path_matches,
};
use super::proxy::mcp::Operation;
use super::sessions::{Grant, Session};

/// Hash the resolved definition, not the input JSON or the credential value.
/// Struct fields have fixed order; tool, method and rule lists retain their order.
pub(super) fn basis(service: &Service, approvers: &std::collections::BTreeSet<String>) -> String {
    use sha2::{Digest, Sha256};
    // A change of eligible voters also retires windows and permissive grants.
    let bytes = if approvers.is_empty() {
        serde_json::to_vec(service)
    } else {
        serde_json::to_vec(&(service, approvers))
    }
    .expect("service has only JSON-compatible fields");
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    pub(super) spend: Option<Box<super::spend::Meter>>,
    pub service: String,
    pub scheme: String,
    pub host: String,
    pub credential: Credential,
    pub scrub_patterns: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateDeny {
    pub rule: String,
    pub scope: RuleScope,
    pub retry_after: u64,
    pub max_requests: u64,
    pub window_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict<T = Injection> {
    Forward(T),
    Hold(T),
    Deny { status: u16, message: String },
    RateLimited(RateDeny),
}

#[derive(Default)]
pub struct Rates {
    hits: HashMap<RateKey, Hit>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum RateKey {
    Request(String),
    Connection(String),
}

struct Hit {
    window_id: u64,
    window_secs: u64,
    count: u64,
}

struct MatchedRate<'a> {
    name: &'a str,
    scope: RuleScope,
    /// Which counter: the rule's scope and where it is written.
    key: RateKey,
    max_requests: u64,
    window_secs: u64,
}

impl Rates {
    fn over_limit(&self, rules: &[MatchedRate<'_>], now: u64) -> Option<RateDeny> {
        for rule in rules {
            if let Some(hit) = self.hits.get(&rule.key) {
                let window = now / rule.window_secs.max(1);
                if hit.window_id == window && hit.count >= rule.max_requests {
                    return Some(rate_deny(rule, now));
                }
            }
        }
        None
    }

    /// Count forwards in this window against every matching rate rule. The
    /// proxy commits one and refuses it on `Some`; policy tests seed a batch.
    fn commit(&mut self, rules: &[MatchedRate<'_>], now: u64, count: u64) -> Option<RateDeny> {
        let mut blocked = None;
        for rule in rules {
            let window = now / rule.window_secs.max(1);
            let hit = self.hits.entry(rule.key.clone()).or_insert(Hit {
                window_id: window,
                window_secs: rule.window_secs,
                count: 0,
            });
            if hit.window_id != window {
                hit.window_id = window;
                hit.window_secs = rule.window_secs;
                hit.count = 0;
            }
            hit.count = hit.count.saturating_add(count);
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

/// Names are tab-free, so the scope tag keeps a global, a vault and a
/// service rule of the same name on separate counters.
fn rate_key(scope: RuleScope, vault: &str, service: &str, rule: &str, window_secs: u64) -> String {
    match scope {
        RuleScope::Global => format!("global\t{rule}\t{window_secs}"),
        RuleScope::Vault => format!("vault\t{vault}\t{rule}\t{window_secs}"),
        RuleScope::Service => format!("service\t{vault}\t{service}\t{rule}\t{window_secs}"),
    }
}

fn rate_deny(rule: &MatchedRate<'_>, now: u64) -> RateDeny {
    let window = now / rule.window_secs.max(1);
    let window_end = window.saturating_add(1).saturating_mul(rule.window_secs);
    RateDeny {
        rule: rule.name.to_string(),
        scope: rule.scope,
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
    pub evidence: Option<&'a Evidence>,
    pub now: u64,
    /// Set once a person has allowed a held request, so the same permission
    /// does not hold it again. Block, never, and the rate limit still apply.
    pub approved: bool,
    /// Set when an approval window covers this call. Like `approved`, but
    /// only for a hold that comes from a permission (steps 5 and 8): an
    /// approval rule still asks every time.
    pub standing: bool,
}

/// The proxy calls this under the session lock, both on arrival and after
/// approval. A hold never spends a rate budget. `check` calls `decide` alone.
pub(crate) fn decide_and_count(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: &mut Rates,
) -> (Verdict, Why) {
    let mut rules = Vec::new();
    let (verdict, why) = decide_inner(config, session, query, Some(rates), &mut rules);
    if matches!(verdict, Verdict::Forward(_))
        && let Some(limit) = rates.commit(&rules, query.now, 1)
    {
        let why = why.at(4, "rate_limit").rule(limit.scope, &limit.rule);
        return (Verdict::RateLimited(limit), why);
    }
    (verdict, why)
}

/// Charge a call that is about to be forwarded against every rate rule it
/// matches. Used when an approval window turned a hold into a forward, so
/// the decision itself was read-only. `Some` means this call is refused.
pub(crate) fn commit(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: &mut Rates,
) -> Option<RateDeny> {
    let mut rules = Vec::new();
    decide_inner(config, session, query, None, &mut rules);
    rates.commit(&rules, query.now, 1)
}

/// The verdict alone, with rates read but not counted.
#[cfg(test)]
pub(crate) fn evaluate(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: &Rates,
) -> Verdict {
    decide(config, session, query, Some(rates)).0
}

/// Which step of the order above decided a call, and what it matched.
/// `reason` is one word per way a step can decide; see docs/reference/agent.md.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Why {
    /// Internal only. The live proxy reports a hit; checks and rechecks never do.
    pub canary: Option<crate::canary::Canary>,
    pub step: u8,
    pub reason: &'static str,
    pub service: Option<String>,
    pub rule: Option<String>,
    /// Set with `rule`: where that rule is written.
    pub scope: Option<RuleScope>,
    pub tools: Vec<String>,
    pub permission: Option<Permission>,
}

impl Why {
    fn initial() -> Self {
        Self {
            canary: None,
            step: 1,
            reason: "session_ended",
            service: None,
            rule: None,
            scope: None,
            tools: Vec::new(),
            permission: None,
        }
    }

    /// This decision, as refused by `limit` when the call was counted.
    pub(crate) fn rate_limited(self, limit: &RateDeny) -> Self {
        self.at(4, "rate_limit").rule(limit.scope, &limit.rule)
    }

    fn at(mut self, step: u8, reason: &'static str) -> Self {
        self.step = step;
        self.reason = reason;
        self
    }

    fn rule(mut self, scope: RuleScope, name: &str) -> Self {
        self.rule = Some(name.to_string());
        self.scope = Some(scope);
        self
    }

    fn permission(mut self, permission: Permission) -> Self {
        self.permission = Some(permission);
        self
    }
}

/// One read-only decision for the proxy and `boopie check`. Both the
/// check report and the audit log name the rule from this decision. Only
/// the pre-send check omits rates: the call already consumed its slot,
/// which may have been the last one.
pub(crate) fn decide(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: Option<&Rates>,
) -> (Verdict, Why) {
    decide_inner(config, session, query, rates, &mut Vec::new())
}

/// Keep the matches from step 4 so a forward can charge exactly those rules
/// without a second pass over all three sets of path globs under the lock.
fn decide_inner<'a>(
    config: &'a TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: Option<&Rates>,
    rate_rules: &mut Vec<MatchedRate<'a>>,
) -> (Verdict, Why) {
    // The first credential-backed service anchors the existing approval
    // machinery. Consent and connection counters cover the *whole* set.
    let mut anchor_rules = Vec::new();
    let connecting = if let Some(Operation::HttpConnect(expected)) =
        query.evidence.and_then(|e| e.mcp.as_ref())
    {
        let scope = http_scope(config, session, query, rates, rate_rules);
        if scope.names != *expected || scope.host != Some(query.host) {
            let why = Why::initial().at(1, "scope_changed");
            if let Some(limit) = scope.limit {
                return (
                    Verdict::RateLimited(limit.clone()),
                    why.rate_limited(&limit),
                );
            }
            return (deny(403, "MCP service scope changed"), why);
        }
        true
    } else {
        false
    };
    let rules = if connecting {
        &mut anchor_rules
    } else {
        rate_rules
    };
    evaluate_with(config, session, query, rates, rules, |service| {
        let credential = match &service.auth {
            super::config::ServiceAuth::Credential(credential) => credential,
            super::config::ServiceAuth::Canary(action) => return Err(*action),
        };
        Ok(Injection {
            // A local handshake does not spend or require a request budget.
            spend: if connecting {
                None
            } else {
                service.spend.map(Box::new)
            },
            service: service.name.clone(),
            scheme: service.scheme.clone(),
            host: service.host.clone(),
            credential: credential.clone(),
            scrub_patterns: service.scrub_patterns,
        })
    })
}

struct HttpScope<'a> {
    names: Vec<String>,
    host: Option<&'a str>,
    limit: Option<RateDeny>,
}

/// Evaluate each service as a local handshake, never as an HTTP call. As
/// with agent discovery, don't trip or identify decoys; require at least
/// one real HTTP service. A shared scope counter is charged only once.
fn http_scope<'a>(
    config: &'a TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: Option<&Rates>,
    rules: &mut Vec<MatchedRate<'a>>,
) -> HttpScope<'a> {
    let mut scope = HttpScope {
        names: Vec::new(),
        host: None,
        limit: None,
    };
    let Some(vault) = config.vault(&session.vault) else {
        return scope;
    };
    let mut seen = std::collections::HashSet::new();
    for service in &vault.services {
        if service.mcp_path.is_some() || !session.services.contains(&service.name) {
            continue;
        }
        let mut matched = Vec::new();
        let (verdict, _) = evaluate_with(
            config,
            session,
            Query {
                host: &service.host,
                ..query
            },
            rates,
            &mut matched,
            |_| Ok(()),
        );
        match verdict {
            Verdict::Forward(()) | Verdict::Hold(()) => {
                if service.credential().is_some() && scope.host.is_none() {
                    scope.host = Some(&service.host);
                }
                scope.names.push(service.name.clone());
                rules.extend(matched.into_iter().filter(|r| seen.insert(r.key.clone())));
            }
            Verdict::RateLimited(limit) => scope.limit = Some(limit),
            Verdict::Deny { .. } => {}
        }
    }
    scope
}

pub(super) fn connection_scope<'a>(
    config: &'a TrustConfig,
    session: &Session,
    rates: &Rates,
) -> Result<(&'a str, Vec<String>), super::Stop> {
    let mut evidence = Evidence::default();
    evidence.mcp = Some(Operation::HttpConnect(Vec::new()));
    let query = Query {
        method: "MCP",
        host: "",
        path: "/initialize",
        now: crate::util::unix_now(),
        evidence: Some(&evidence),
        approved: false,
        standing: false,
    };
    let scope = http_scope(config, session, query, Some(rates), &mut Vec::new());
    match scope.host {
        Some(host) => Ok((host, scope.names)),
        None => Err(scope
            .limit
            .map(super::rate_stop)
            .unwrap_or_else(|| super::deny_stop(403, "no available HTTP services".into()))),
    }
}

/// Only the agent's dry run sees the policy a decoy advertises. The unit
/// payload cannot be used for a real dispatch or an approval. Decoys never
/// acquire approval windows or spend rates on live requests.
pub(super) fn preview_canary(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: &Rates,
) -> (Verdict<()>, Why) {
    evaluate_with(config, session, query, Some(rates), &mut Vec::new(), |_| {
        Ok(())
    })
}

fn evaluate_with<'a, T>(
    config: &'a TrustConfig,
    session: &Session,
    query: Query<'_>,
    rates: Option<&Rates>,
    rate_rules: &mut Vec<MatchedRate<'a>>,
    prepare: impl FnOnce(&Service) -> Result<T, crate::canary::Canary>,
) -> (Verdict<T>, Why) {
    let Query {
        method,
        host,
        path,
        evidence,
        now,
        approved,
        standing,
    } = query;
    let why = Why::initial();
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

    // Recheck after reload and service additions, not just at issuance.
    if session.machine_id.is_some() && service.spend.is_some_and(|meter| !meter.has_shared_cap()) {
        return (
            deny(403, "machine sessions require a shared spend cap"),
            why.at(1, "shared_spend_required"),
        );
    }
    let injection = match prepare(service) {
        Ok(injection) => injection,
        Err(action) => {
            why.canary = Some(action);
            return (
                deny(403, "permission is never"),
                why.at(8, "service_permission")
                    .permission(Permission::Never),
            );
        }
    };

    // MCP has one real HTTP endpoint. Only the gateway can supply a
    // validated operation, carried unchanged through approval and dispatch.
    let tools = match (&service.mcp_path, evidence.and_then(|e| e.mcp.as_ref())) {
        (None, None | Some(Operation::Http { .. })) => Some(matching_tools(service, method, path)),
        // None is a local connection, distinct from a request matching no tools.
        (Some(_), Some(Operation::Connect)) | (None, Some(Operation::HttpConnect(_)))
            if method == "MCP" && path == "/initialize" =>
        {
            None
        }
        (Some(endpoint), Some(Operation::Call { tool, .. }))
            if method == "POST" && endpoint == path =>
        {
            let Some(tool) = service.tools.iter().find(|t| t.name == *tool) else {
                return (deny(403, "unknown tool"), why.at(1, "no_matching_tool"));
            };
            Some(vec![tool])
        }
        _ => {
            return (
                deny(403, "MCP gateway required"),
                why.at(1, "unsupported_operation"),
            );
        }
    };
    if let Some(super::Source::Mint(issuer)) = service.credential().map(|c| &c.source)
        && !issuer.allows(method, path)
    {
        return (
            deny(403, "unsupported issuer operation"),
            why.at(1, "unsupported_operation"),
        );
    }
    let Some(matched) = matched_rules(config, vault, service, method, path, evidence) else {
        return (
            deny(403, "request body cannot be evaluated"),
            why.at(2, "body_unavailable"),
        );
    };
    if let Some(hit) = matched
        .iter()
        .find(|hit| matches!(hit.rule.action, Action::Block))
    {
        return (
            deny(
                403,
                format!("blocked by {}", hit.scope.label(&hit.rule.name)),
            ),
            why.at(2, "block_rule").rule(hit.scope, &hit.rule.name),
        );
    }

    let granted = if let Some(tools) = &tools {
        why.tools = tools.iter().map(|tool| tool.name.clone()).collect();
        grant_permission(session, service, tools)
    } else {
        // The MCP service default is `never`. Check the effective permissions
        // of its tools instead: at least one must be available.
        let available = if service.tools.is_empty() {
            listed_permission(session, service, None) != Permission::Never
        } else {
            service
                .tools
                .iter()
                .any(|t| listed_permission(session, service, Some(t)) != Permission::Never)
        };
        if !available {
            return (deny(403, "no available tools"), why.at(3, "grant_never"));
        }
        None
    };
    let floor = stale_floor(session, service);
    if granted == Some(Permission::Never) || floor == Some(Permission::Never) {
        return (
            deny(403, "permission is never"),
            why.at(3, "grant_never").permission(Permission::Never),
        );
    }

    let namespace = if tools.is_none() {
        RateKey::Connection
    } else {
        RateKey::Request
    };
    *rate_rules = matched_rates(&vault.name, &service.name, &matched, namespace);
    if let Some(rates) = rates
        && let Some(limit) = rates.over_limit(rate_rules, now)
    {
        let why = why.at(4, "rate_limit").rule(limit.scope, &limit.rule);
        return (Verdict::RateLimited(limit), why);
    }

    // Return only after collecting the same counters on arrival and on
    // locked release. Neither a standing approval nor a grant skips consent.
    let Some(tools) = tools else {
        let verdict = if approved {
            Verdict::Forward(injection)
        } else {
            Verdict::Hold(injection)
        };
        return (
            verdict,
            why.at(5, "mcp_connect").permission(Permission::Approval),
        );
    };
    let configured = configured_permission(service, &tools);
    // A whole-service grant can restrict an allow rule, but cannot open
    // paths outside the configured tools. A stale floor never substitutes
    // for the configured permission, even after a person approves the call.
    let unmatched = tools.is_empty() && !service.tools.is_empty();
    let replacement = granted.filter(|_| !unmatched);
    let perm = replacement.unwrap_or(configured);
    if service.mcp_path.is_some() && perm == Permission::Never {
        return (
            deny(403, "permission is never"),
            why.at(8, "tool_permission").permission(perm),
        );
    }
    // The parser keeps allow out of global and vault rules; the scope check
    // here means a hand-built config cannot loosen every service either.
    let allow = matched
        .iter()
        .find(|hit| hit.scope == RuleScope::Service && matches!(hit.rule.action, Action::Allow));
    // Only hold calls that could be sent. Never turn a denial into access,
    // and never let a standing approval or allow rule substitute for quorum.
    let releasable = perm != Permission::Never || allow.is_some();
    if (service.step_up || service.two_person) && !approved && releasable {
        let reason = if service.step_up {
            "step_up"
        } else {
            "two_person"
        };
        return (
            Verdict::Hold(injection),
            why.at(5, reason).permission(Permission::Approval),
        );
    }
    if !approved
        && !standing
        && (granted == Some(Permission::Approval) || floor == Some(Permission::Approval))
        && releasable
    {
        return (
            Verdict::Hold(injection),
            why.at(5, "grant_approval").permission(Permission::Approval),
        );
    }
    if !approved
        && !service.two_person
        && !service.step_up
        && let Some(hit) = matched
            .iter()
            .find(|hit| matches!(hit.rule.action, Action::Approval))
    {
        return (
            Verdict::Hold(injection),
            why.at(6, "approval_rule").rule(hit.scope, &hit.rule.name),
        );
    }
    if let Some(hit) = allow {
        return (
            Verdict::Forward(injection),
            why.at(7, "allow_rule").rule(hit.scope, &hit.rule.name),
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

/// Seed one isolated policy case using the same matching and counters as
/// a live forward, without replaying each previous request.
pub(super) fn seed_rates(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    count: u64,
) -> Rates {
    let mut rates = Rates::default();
    if count > 0 {
        let mut rules = Vec::new();
        decide_inner(config, session, query, None, &mut rules);
        let _ = rates.commit(&rules, query.now, count);
    }
    rates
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

/// A rule that matched one call, and the scope it was written in.
struct Matched<'a> {
    scope: RuleScope,
    rule: &'a Rule,
}

impl Matched<'_> {
    fn candidate(&self, method: &str, path: &str) -> bool {
        method_ok(&self.rule.methods, method) && path_matches(&self.rule.path, path)
    }
}

fn scoped_rules<'a>(
    config: &'a TrustConfig,
    vault: &'a Vault,
    service: &'a Service,
) -> impl Iterator<Item = Matched<'a>> {
    let scopes = [
        (RuleScope::Global, &config.rules),
        (RuleScope::Vault, &vault.rules),
        (RuleScope::Service, &service.rules),
    ];
    scopes
        .into_iter()
        .flat_map(|(scope, rules)| rules.iter().map(move |rule| Matched { scope, rule }))
}

/// Prepare answers outside the console lock. This snapshot can only select
/// what to inspect; the actual decision repeats membership and rule checks.
pub(super) fn inspect(
    config: &TrustConfig,
    session: &Session,
    query: Query<'_>,
    input: Input<'_>,
) -> Evidence {
    if session.is_open(query.now)
        && let Some(vault) = config.vault(&session.vault)
        && let Ok(host) = super::config::canonical_host(query.host)
        && let Some(service) = vault.services.iter().find(|s| s.host == host)
        && session.services.contains(&service.name)
    {
        let candidates = scoped_rules(config, vault, service)
            .filter(|hit| hit.rule.needs_body() && hit.candidate(query.method, query.path))
            .map(|hit| (hit.scope, hit.rule));
        Evidence::inspect(candidates, input)
    } else {
        Evidence::default()
    }
}

/// Every rule that matches the call, global first, then the vault's, then
/// the service's, each in file order. Unknown is never a negative match.
fn matched_rules<'a>(
    config: &'a TrustConfig,
    vault: &'a Vault,
    service: &'a Service,
    method: &str,
    path: &str,
    evidence: Option<&Evidence>,
) -> Option<Vec<Matched<'a>>> {
    let mut matched = Vec::new();
    for hit in scoped_rules(config, vault, service).filter(|hit| hit.candidate(method, path)) {
        if !hit.rule.needs_body()
            || evidence?.matches(hit.scope, hit.rule, &service.credential()?.placement)?
        {
            matched.push(hit);
        }
    }
    Some(matched)
}

fn matched_rates<'a>(
    vault: &str,
    service: &str,
    matched: &[Matched<'a>],
    namespace: fn(String) -> RateKey,
) -> Vec<MatchedRate<'a>> {
    matched
        .iter()
        .filter_map(|hit| match hit.rule.action {
            Action::RateLimit {
                max_requests,
                window_secs,
            } => Some(MatchedRate {
                name: &hit.rule.name,
                scope: hit.scope,
                key: namespace(rate_key(
                    hit.scope,
                    vault,
                    service,
                    &hit.rule.name,
                    window_secs,
                )),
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
    let permission = service.effective_permission(permission);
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

fn deny<T>(status: u16, message: impl Into<String>) -> Verdict<T> {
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
            machine_id: None,
            process_bound: false,
            spend: None,
            label: "agent".into(),
            started_by: "a@example.com".into(),
            vault: "agents".into(),
            services: services.iter().map(|s| (*s).to_string()).collect(),
            ssh_keys: Vec::new(),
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
            evidence: None,
            now,
            approved: false,
            standing: false,
        }
    }

    fn rate_rules<'a>(
        config: &'a TrustConfig,
        session: &Session,
        method: &str,
        host: &str,
        path: &str,
    ) -> Vec<MatchedRate<'a>> {
        let mut rules = Vec::new();
        decide_inner(config, session, to(host, method, path), None, &mut rules);
        rules
    }

    fn eval(session: &Session, method: &str, path: &str, rates: &Rates, approved: bool) -> Verdict {
        evaluate(
            &example(),
            session,
            Query {
                method,
                host: "api.example.com",
                path,
                evidence: None,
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
                evidence: None,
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
    fn rate_limit_is_shared_by_sessions_and_blocks_before_approval() {
        let cfg = example();
        let session = open_session(&["example-api"], vec![]);
        let mut rates = Rates::default();
        let rules = rate_rules(&cfg, &session, "POST", "api.example.com", "/v1/items");
        let now = 1_500_000;
        for _ in 0..30 {
            assert!(rates.commit(&rules, now, 1).is_none());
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
                json_equals: None,
                graphql_operation: None,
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
        // Configured never is a default, not a block rule.
        cfg.vaults[0].services[0].permission = Permission::Never;
        assert!(matches!(
            evaluate(&cfg, &session, at("GET", "/health", 1_500_000), &rates),
            Verdict::Forward(_)
        ));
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
                json_equals: None,
                graphql_operation: None,
            });
        cfg.vaults[0].services[0]
            .rules
            .push(super::super::config::Rule {
                name: "hold-exports".into(),
                methods: vec!["GET".into()],
                path: "/v1/export".into(),
                action: Action::Approval,
                json_equals: None,
                graphql_operation: None,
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
            assert!(spent.commit(&rules, 1_500_000, 1).is_none());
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
                evidence: None,
            },
            Some(&rates),
        );
        assert_eq!((w.step, w.reason), (1, "no_service"));
        let mut ended = open_session(&["example-api"], vec![]);
        ended.stopped = true;
        let w = why(&cfg, &ended, "GET", "/v1/items", &rates);
        assert_eq!((w.step, w.reason), (1, "session_ended"));
    }

    /// Two vaults, global and vault rules, and in `agents` two services whose
    /// rate rules share a name.
    fn layered() -> TrustConfig {
        let service = |name: &str, host: &str, rules: &str| {
            format!(
                r#"{{"name":"{name}","host":"{host}","scheme":"https","credential":{{"header":"authorization","value_file":"tok"}},"permission":"always","rules":{rules}}}"#
            )
        };
        let open_api = service(
            "example-api",
            "api.example.com",
            r#"[{"name":"open","path":"*","action":"allow"},
                {"name":"no-billing","path":"/billing/*","action":"block"},
                {"name":"calls","path":"/v1/*","action":"rate_limit","max_requests":5,"window_secs":60}]"#,
        );
        let other = service(
            "example-other",
            "other.example.com",
            r#"[{"name":"calls","path":"/v1/*","action":"rate_limit","max_requests":5,"window_secs":60}]"#,
        );
        let builds = service("example-api", "api.example.com", "[]");
        let json = format!(
            r#"{{"rules":[
                {{"name":"no-exports","path":"/v1/export*","action":"block"}},
                {{"name":"hold-deletes","methods":["DELETE"],"path":"*","action":"approval"}},
                {{"name":"calls","path":"/v1/shared*","action":"rate_limit","max_requests":2,"window_secs":60}}
              ],
              "vaults":[
                {{"name":"agents","rules":[
                    {{"name":"no-billing","path":"/billing/*","action":"block"}},
                    {{"name":"hold-puts","methods":["PUT"],"path":"*","action":"approval"}},
                    {{"name":"calls","path":"/v1/vault*","action":"rate_limit","max_requests":1,"window_secs":60}}
                  ],"services":[{open_api},{other}]}},
                {{"name":"builds","services":[{builds}]}}
              ]}}"#
        );
        TrustConfig::parse(json.as_bytes()).expect("layered config")
    }

    /// A session in a vault of [`layered`], its grants bound to that vault.
    fn in_vault(vault: &str, services: &[&str], grants: Vec<Grant>) -> Session {
        let mut session = open_session(services, grants);
        session.vault = vault.into();
        let cfg = layered();
        for grant in &mut session.grants {
            grant.basis = cfg
                .service(vault, &grant.service)
                .map(|service| service.basis.clone());
        }
        session
    }

    fn to<'a>(host: &'a str, method: &'a str, path: &'a str) -> Query<'a> {
        Query {
            method,
            host,
            path,
            evidence: None,
            now: 1_500_000,
            approved: false,
            standing: false,
        }
    }

    const API: &str = "api.example.com";
    const OTHER: &str = "other.example.com";

    #[test]
    fn a_global_block_beats_a_service_allow_and_a_grant_in_every_vault() {
        let cfg = layered();
        let rates = Rates::default();
        let always = vec![Grant {
            service: "example-api".into(),
            tool: None,
            permission: Permission::Always,
            basis: None,
        }];
        for vault in ["agents", "builds"] {
            let session = in_vault(vault, &["example-api"], always.clone());
            let (verdict, why) = decide(
                &cfg,
                &session,
                to(API, "GET", "/v1/export/all"),
                Some(&rates),
            );
            assert!(
                matches!(verdict, Verdict::Deny { status: 403, ref message } if message == "blocked by global rule no-exports"),
                "{vault}: {verdict:?}"
            );
            assert_eq!((why.step, why.reason), (2, "block_rule"));
            assert_eq!(why.rule.as_deref(), Some("no-exports"));
            assert_eq!(why.scope, Some(RuleScope::Global));
        }
    }

    #[test]
    fn a_vault_block_covers_its_own_vault_and_is_named_before_the_service_rule() {
        let cfg = layered();
        let rates = Rates::default();
        let agents = in_vault("agents", &["example-api", "example-other"], vec![]);
        let (verdict, why) = decide(&cfg, &agents, to(API, "GET", "/billing/x"), Some(&rates));
        assert!(
            matches!(verdict, Verdict::Deny { ref message, .. } if message == "blocked by vault rule no-billing"),
            "{verdict:?}"
        );
        assert_eq!(why.scope, Some(RuleScope::Vault));
        let (verdict, why) = decide(&cfg, &agents, to(OTHER, "GET", "/billing/x"), Some(&rates));
        assert!(matches!(verdict, Verdict::Deny { .. }), "{verdict:?}");
        assert_eq!((why.step, why.scope), (2, Some(RuleScope::Vault)));

        let builds = in_vault("builds", &["example-api"], vec![]);
        let (verdict, why) = decide(&cfg, &builds, to(API, "GET", "/billing/x"), Some(&rates));
        assert!(matches!(verdict, Verdict::Forward(_)), "{verdict:?}");
        assert_eq!((why.step, why.reason), (8, "service_permission"));
        assert_eq!(why.scope, None);
    }

    #[test]
    fn approval_does_not_bypass_blocks_or_a_never_grant() {
        let mut cfg = layered();
        let mut session = in_vault("agents", &["example-api"], vec![]);
        let mut rates = Rates::default();
        let approved = |path| Query {
            approved: true,
            ..to(API, "GET", path)
        };
        for (path, scope) in [
            ("/v1/export", RuleScope::Global),
            ("/billing/x", RuleScope::Vault),
            ("/billing/x", RuleScope::Service),
        ] {
            if scope == RuleScope::Service {
                cfg.vaults[0].rules.clear();
            }
            let (verdict, why) = decide_and_count(&cfg, &session, approved(path), &mut rates);
            assert!(matches!(verdict, Verdict::Deny { .. }));
            assert_eq!((why.step, why.scope), (2, Some(scope)));
        }
        session.grants.push(Grant {
            service: "example-api".into(),
            tool: None,
            permission: Permission::Never,
            basis: Some(
                cfg.service(&session.vault, "example-api")
                    .expect("service")
                    .basis
                    .clone(),
            ),
        });
        let (verdict, why) = decide_and_count(&cfg, &session, approved("/v1/items"), &mut rates);
        assert!(matches!(verdict, Verdict::Deny { .. }));
        assert_eq!(why.reason, "grant_never");
    }

    #[test]
    fn global_and_vault_approval_rules_hold_before_a_service_allow() {
        let cfg = layered();
        let rates = Rates::default();
        let always = vec![Grant {
            service: "example-api".into(),
            tool: None,
            permission: Permission::Always,
            basis: None,
        }];
        let agents = in_vault("agents", &["example-api"], always.clone());
        let builds = in_vault("builds", &["example-api"], always);

        for session in [&agents, &builds] {
            let (verdict, why) = decide(
                &cfg,
                session,
                to(API, "DELETE", "/v1/items/1"),
                Some(&rates),
            );
            assert!(matches!(verdict, Verdict::Hold(_)), "{verdict:?}");
            assert_eq!((why.step, why.reason), (6, "approval_rule"));
            assert_eq!(why.rule.as_deref(), Some("hold-deletes"));
            assert_eq!(why.scope, Some(RuleScope::Global));
            let mut approved = to(API, "DELETE", "/v1/items/1");
            approved.approved = true;
            assert!(matches!(
                evaluate(&cfg, session, approved, &rates),
                Verdict::Forward(_)
            ));
        }

        let (verdict, why) = decide(&cfg, &agents, to(API, "PUT", "/v1/items/1"), Some(&rates));
        assert!(matches!(verdict, Verdict::Hold(_)), "{verdict:?}");
        assert_eq!(
            (why.rule.as_deref(), why.scope),
            (Some("hold-puts"), Some(RuleScope::Vault))
        );
        let (verdict, why) = decide(&cfg, &builds, to(API, "PUT", "/v1/items/1"), Some(&rates));
        assert!(matches!(verdict, Verdict::Forward(_)), "{verdict:?}");
        assert_eq!((why.step, why.reason), (8, "grant"));

        // Without the vault and global rules in the way, the service allow rule decides.
        let (verdict, why) = decide(&cfg, &agents, to(API, "GET", "/v1/items"), Some(&rates));
        assert!(matches!(verdict, Verdict::Forward(_)), "{verdict:?}");
        assert_eq!((why.step, why.reason), (7, "allow_rule"));
        assert_eq!(why.scope, Some(RuleScope::Service));
    }

    fn forward(cfg: &TrustConfig, rates: &mut Rates, session: &Session, host: &str, path: &str) {
        assert!(
            matches!(
                decide_and_count(cfg, session, to(host, "GET", path), rates).0,
                Verdict::Forward(_)
            ),
            "{host}{path}"
        );
    }

    fn limited_by(
        cfg: &TrustConfig,
        rates: &Rates,
        session: &Session,
        host: &str,
        path: &str,
    ) -> Option<(RuleScope, String)> {
        let query = to(host, "GET", path);
        let (verdict, why) = decide(cfg, session, query, Some(rates));
        let approved = Query {
            approved: true,
            ..query
        };
        assert_eq!(
            evaluate(cfg, session, approved, rates),
            verdict,
            "approval does not change a rate decision"
        );
        match verdict {
            Verdict::RateLimited(limit) => {
                assert_eq!((why.step, why.reason), (4, "rate_limit"));
                assert_eq!(why.scope, Some(limit.scope));
                assert_eq!(why.rule.as_deref(), Some(limit.rule.as_str()));
                Some((limit.scope, limit.rule))
            }
            _ => None,
        }
    }

    #[test]
    fn a_global_rate_limit_has_one_counter_for_every_vault() {
        let cfg = layered();
        let mut rates = Rates::default();
        let agents = in_vault("agents", &["example-api"], vec![]);
        let builds = in_vault("builds", &["example-api"], vec![]);
        forward(&cfg, &mut rates, &agents, API, "/v1/shared/a");
        forward(&cfg, &mut rates, &builds, API, "/v1/shared/b");
        for session in [&agents, &builds] {
            assert_eq!(
                limited_by(&cfg, &rates, session, API, "/v1/shared/c"),
                Some((RuleScope::Global, "calls".to_string()))
            );
        }
        let rules = rate_rules(&cfg, &agents, "GET", API, "/v1/shared/c");
        let limit = rates.commit(&rules, 1_500_000, 1).expect("over the limit");
        assert_eq!((limit.scope, limit.max_requests), (RuleScope::Global, 2));
        // The service's own counter for the same name is apart, and not spent.
        assert_eq!(limited_by(&cfg, &rates, &agents, API, "/v1/items"), None);
    }

    #[test]
    fn rules_of_one_name_in_other_scopes_or_services_count_apart() {
        let cfg = layered();
        let mut rates = Rates::default();
        let agents = in_vault("agents", &["example-api", "example-other"], vec![]);
        let builds = in_vault("builds", &["example-api"], vec![]);

        // The vault rule is one counter for both services in `agents`.
        forward(&cfg, &mut rates, &agents, API, "/v1/vault/a");
        assert_eq!(
            limited_by(&cfg, &rates, &agents, OTHER, "/v1/vault/b"),
            Some((RuleScope::Vault, "calls".to_string()))
        );
        assert_eq!(limited_by(&cfg, &rates, &builds, API, "/v1/vault/b"), None);

        // Each service's own `calls` rule is its own counter: four more calls
        // to the first service spend it, and the second is still open.
        for i in 0..4 {
            forward(&cfg, &mut rates, &agents, API, &format!("/v1/items/{i}"));
        }
        assert_eq!(
            limited_by(&cfg, &rates, &agents, API, "/v1/items/x"),
            Some((RuleScope::Service, "calls".to_string()))
        );
        assert_eq!(
            limited_by(&cfg, &rates, &agents, OTHER, "/v1/items/x"),
            None
        );
        assert_eq!(limited_by(&cfg, &rates, &builds, API, "/v1/items/x"), None);
    }

    #[test]
    fn a_rule_above_a_service_never_allows_even_when_built_by_hand() {
        let mut cfg = example();
        cfg.rules.push(super::super::config::Rule {
            name: "open".into(),
            methods: Vec::new(),
            path: "*".into(),
            action: Action::Allow,
            json_equals: None,
            graphql_operation: None,
        });
        cfg.vaults[0].rules.push(super::super::config::Rule {
            name: "open".into(),
            methods: Vec::new(),
            path: "*".into(),
            action: Action::Allow,
            json_equals: None,
            graphql_operation: None,
        });
        let session = open_session(&["example-api"], vec![]);
        let rates = Rates::default();
        let (verdict, why) = decide(&cfg, &session, at("GET", "/other", 1_500_000), Some(&rates));
        assert!(
            matches!(verdict, Verdict::Deny { ref message, .. } if message == "permission is never"),
            "{verdict:?}"
        );
        assert_eq!((why.step, why.reason), (8, "no_matching_tool"));
    }

    #[test]
    fn the_example_global_and_vault_rules_apply() {
        let cfg = example();
        let session = open_session(&["example-search"], vec![]);
        let rates = Rates::default();
        let search = |method| Query {
            method,
            host: "search.example.com",
            evidence: None,
            path: "/v1/items",
            now: 1_500_000,
            approved: false,
            standing: false,
        };
        let (verdict, why) = decide(&cfg, &session, search("DELETE"), Some(&rates));
        assert!(matches!(verdict, Verdict::Hold(_)), "{verdict:?}");
        assert_eq!(why.rule.as_deref(), Some("deletes-need-approval"));
        assert!(matches!(
            evaluate(&cfg, &session, search("GET"), &rates),
            Verdict::Forward(_)
        ));
        let rules = rate_rules(&cfg, &session, "GET", "search.example.com", "/v1/items");
        assert_eq!(rules.len(), 1);
        assert_eq!(
            (rules[0].name, rules[0].scope, rules[0].max_requests),
            ("calls-per-hour", RuleScope::Vault, 1000)
        );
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
