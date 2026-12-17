//! `boopie config check` and `boopie config test`: the trust file checked as
//! startup checks it, and a file of calls run through the policy the proxy
//! uses, each with the outcome it should get.
//!
//! A case's URL goes through the proxy's own target parser, its outcome comes
//! from `policy::decide`, and it is reported as the check route reports one
//! call. Nothing here reads a credential file, asks the secret store, opens a
//! socket, or holds a session token: a case's session is made up for the
//! case, and has none.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use serde::{Deserialize, Serialize};

use super::config::{Permission, Source, TrustConfig};
use super::policy::{self, Query};
use super::sessions::{Grant, Session, check_session_shape};
use super::{agent_routes, proxy};
use crate::agent_api::{CheckReport, Outcome};
use crate::secrets::valid_name;
use crate::util::{clean_text, is_display_control};

/// Largest cases file read.
pub const MAX_CASES_FILE: usize = 1024 * 1024;
const MAX_CASES: usize = 10_000;
const MAX_SENT_BEFORE: u64 = 1_000_000;
const MAX_MATCHER_STEPS: u64 = 500_000_000;
/// Every case is decided at this moment, 2026-01-01T00:00:00Z. It starts a
/// minute, an hour and a day, so each rate window is whole and the output
/// does not change from run to run.
const NOW: u64 = 1_767_225_600;

/// What the trust file holds, for `boopie config check`. Names only: a
/// credential is listed by its file or secret name, never its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfigSummary {
    pub vaults: Vec<VaultSummary>,
    /// Files in the credentials directory that startup reads.
    pub credential_files: Vec<String>,
    /// Secret names fetched from the secret store, one request at a time.
    /// Startup needs the secret store when this is not empty.
    pub secrets: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VaultSummary {
    pub name: String,
    pub services: Vec<ServiceSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceSummary {
    pub name: String,
    pub host: String,
    pub scheme: String,
    pub permission: Permission,
    pub tools: usize,
    pub rules: usize,
    pub credential: CredentialName,
}

/// `source` is `file` or `secret_store`; `name` is the file or secret name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CredentialName {
    pub source: &'static str,
    pub name: String,
}

pub fn summarize(config: &TrustConfig) -> ConfigSummary {
    let mut files = Vec::new();
    let mut secrets = Vec::new();
    let vaults = config
        .vaults
        .iter()
        .map(|vault| VaultSummary {
            name: vault.name.clone(),
            services: vault
                .services
                .iter()
                .map(|service| {
                    let credential = &service.credential;
                    let name = match &credential.source {
                        Source::File(name) => {
                            files.push(name.clone());
                            name.clone()
                        }
                        Source::SecretStore(name) => {
                            secrets.push(name.clone());
                            name.clone()
                        }
                    };
                    ServiceSummary {
                        name: service.name.clone(),
                        host: service.host.clone(),
                        scheme: service.scheme.clone(),
                        permission: service.permission,
                        tools: service.tools.len(),
                        rules: service.rules.len(),
                        credential: CredentialName {
                            source: credential.source_kind(),
                            name,
                        },
                    }
                })
                .collect(),
        })
        .collect();
    files.sort();
    files.dedup();
    secrets.sort();
    secrets.dedup();
    ConfigSummary {
        vaults,
        credential_files: files,
        secrets,
    }
}

/// What a case expects. `reason` and `rule` are checked only when set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Want {
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CaseResult {
    pub index: usize,
    /// The case's `name`, or `cases[N]` when it has none.
    pub name: String,
    pub vault: String,
    pub url: String,
    pub sent_before: u64,
    pub approved: bool,
    pub want: Want,
    /// What the check route would answer for this call.
    pub got: CheckReport,
    pub pass: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CasesReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<CaseResult>,
    /// Qualified names in stable order. Config names cannot contain `/`.
    pub uncovered: BTreeSet<String>,
}

/// Only count what the policy reported, not rules that might have matched
/// had another step not decided the call first.
fn uncovered(config: &TrustConfig, cases: &[CaseResult]) -> BTreeSet<String> {
    let mut gaps = BTreeSet::new();
    for vault in &config.vaults {
        for service in &vault.services {
            let key = format!("{}/{}", vault.name, service.name);
            for tool in &service.tools {
                gaps.insert(format!("{key}/tool/{}", tool.name));
            }
            for rule in &service.rules {
                gaps.insert(format!("{key}/service-rule/{}", rule.name));
            }
            gaps.insert(key);
        }
    }
    for case in cases {
        if gaps.is_empty() {
            break;
        }
        // Step 1 may name a service the session cannot access. No policy
        // for that service has run yet.
        if case.got.step > 1
            && let Some(service) = &case.got.service
        {
            let key = format!("{}/{service}", case.vault);
            gaps.remove(&key);
            for tool in &case.got.tools {
                gaps.remove(&format!("{key}/tool/{tool}"));
            }
            if let Some(rule) = &case.got.rule {
                gaps.remove(&format!("{key}/service-rule/{rule}"));
            }
        }
    }
    gaps
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    session: Option<RawSession>,
    cases: Vec<RawCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSession {
    vault: String,
    #[serde(default)]
    services: Option<Vec<String>>,
    #[serde(default)]
    grants: Vec<RawGrant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrant {
    service: String,
    #[serde(default)]
    tool: Option<String>,
    permission: Permission,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    session: Option<RawSession>,
    method: String,
    url: String,
    #[serde(default)]
    sent_before: u64,
    #[serde(default)]
    approved: bool,
    expect: Outcome,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    rule: Option<String>,
}

/// One case, checked and ready to decide.
struct Case {
    name: String,
    session: Rc<Session>,
    approved: bool,
    method: String,
    url: String,
    host: String,
    path: String,
    sent_before: u64,
    want: Want,
}

/// Check every case in `bytes` against `config`, then decide each one. A
/// case that cannot be run (an unknown vault, a URL the proxy would refuse)
/// fails the whole file with its location, before any case is decided.
pub fn run_cases(config: &TrustConfig, bytes: &[u8]) -> Result<CasesReport, String> {
    let cases = parse_cases(config, bytes)?;
    let steps = matcher_steps(config, &cases);
    if steps > MAX_MATCHER_STEPS {
        return Err(format!(
            "cases file: needs about {steps} matcher steps, the limit is {MAX_MATCHER_STEPS}; split it into smaller files"
        ));
    }
    let results: Vec<CaseResult> = cases
        .into_iter()
        .enumerate()
        .map(|(index, case)| decide_case(config, index, case))
        .collect();
    let passed = results.iter().filter(|r| r.pass).count();
    Ok(CasesReport {
        total: results.len(),
        passed,
        failed: results.len() - passed,
        uncovered: uncovered(config, &results),
        cases: results,
    })
}

/// Bound the full suite before matching anything. The glob matcher visits
/// one row of path.len() + 1 cells per pattern byte. Charge every pattern
/// regardless of method or early refusal, two rule passes (seeding and
/// decision), and a second pass for approved cases. Both inputs are bounded.
fn matcher_steps(config: &TrustConfig, cases: &[Case]) -> u64 {
    let mut weights = HashMap::new();
    for vault in &config.vaults {
        for service in &vault.services {
            let tools: u64 = service.tools.iter().map(|t| t.path.len() as u64).sum();
            let rules: u64 = service.rules.iter().map(|r| r.path.len() as u64).sum();
            weights.insert(
                (vault.name.as_str(), service.host.as_str()),
                tools + 2 * rules,
            );
        }
    }
    cases
        .iter()
        .map(|case| {
            let key = (case.session.vault.as_str(), case.host.as_str());
            let weight = weights.get(&key).copied().unwrap_or(0);
            (case.path.len() as u64 + 1) * weight * if case.approved { 2 } else { 1 }
        })
        .sum()
}

fn parse_cases(config: &TrustConfig, bytes: &[u8]) -> Result<Vec<Case>, String> {
    if bytes.len() > MAX_CASES_FILE {
        return Err("cases file is larger than 1 MiB".into());
    }
    let raw: RawFile = serde_json::from_slice(bytes).map_err(|e| format!("cases file: {e}"))?;
    if raw.cases.is_empty() {
        return Err("cases: list at least one case".into());
    }
    if raw.cases.len() > MAX_CASES {
        return Err(format!("cases: at most {MAX_CASES} cases"));
    }
    let shared = match &raw.session {
        Some(session) => Some(build_session(config, session, "session")?),
        None => None,
    };
    let mut cases = Vec::with_capacity(raw.cases.len());
    for (i, case) in raw.cases.into_iter().enumerate() {
        let label = format!("cases[{i}]");
        let session = match (&case.session, &shared) {
            (Some(own), _) => build_session(config, own, &format!("{label}.session"))?,
            (None, Some(shared)) => shared.clone(),
            (None, None) => {
                return Err(format!(
                    "{label}.session: required, here or at the top of the file"
                ));
            }
        };
        if case
            .name
            .as_deref()
            .is_some_and(|s| s.chars().any(is_display_control))
        {
            return Err(format!("{label}.name: display controls are not accepted"));
        }
        if case.reason.as_deref().is_some_and(|s| {
            !(1..=64).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) {
            return Err(format!("{label}.reason: must be 1-64 of a-z or _"));
        }
        if case.rule.as_deref().is_some_and(|s| !valid_name(s)) {
            return Err(format!("{label}.rule: must be a valid rule name"));
        }
        let method = case.method;
        if !proxy::proxy_method(&method) {
            return Err(format!(
                "{label}.method: must be one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, in upper case as the proxy reads it"
            ));
        }
        let (host, path) =
            proxy::call_target(&case.url).map_err(|e| format!("{label}.url: {e}"))?;
        if case.sent_before > MAX_SENT_BEFORE {
            return Err(format!(
                "{label}.sent_before: must be at most {MAX_SENT_BEFORE}"
            ));
        }
        cases.push(Case {
            name: case.name.unwrap_or(label),
            session,
            approved: case.approved,
            method,
            url: case.url,
            host,
            path,
            sent_before: case.sent_before,
            want: Want {
                outcome: case.expect,
                reason: case.reason,
                rule: case.rule,
            },
        });
    }
    Ok(cases)
}

/// A session as the admin page would make it, open at [`NOW`], with no
/// token. Leaving out `services` lists every service in the vault.
fn build_session(
    config: &TrustConfig,
    raw: &RawSession,
    label: &str,
) -> Result<Rc<Session>, String> {
    let Some(vault) = config.vault(&raw.vault) else {
        return Err(format!(
            "{label}.vault: the trust config has no vault named {:?}",
            clean_text(&raw.vault, 64)
        ));
    };
    let services: Vec<String> = match &raw.services {
        Some(list) => {
            let mut names = Vec::new();
            for name in list {
                if config.service(&vault.name, name).is_none() {
                    return Err(format!(
                        "{label}.services: vault {} has no service named {:?}",
                        vault.name,
                        clean_text(name, 64)
                    ));
                }
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
            names
        }
        None => vault.services.iter().map(|s| s.name.clone()).collect(),
    };
    let mut seen = HashSet::new();
    let mut grants = Vec::with_capacity(raw.grants.len());
    for (j, grant) in raw.grants.iter().enumerate() {
        let glabel = format!("{label}.grants[{j}]");
        if !services.contains(&grant.service) {
            return Err(format!(
                "{glabel}.service: {:?} is not one of this session's services",
                clean_text(&grant.service, 64)
            ));
        }
        if let Some(tool) = &grant.tool {
            let service = config.service(&vault.name, &grant.service);
            if !service.is_some_and(|s| s.tools.iter().any(|t| t.name == *tool)) {
                return Err(format!(
                    "{glabel}.tool: service {} has no tool named {:?}",
                    grant.service,
                    clean_text(tool, 64)
                ));
            }
        }
        if !seen.insert((grant.service.clone(), grant.tool.clone())) {
            return Err(format!(
                "{glabel}: a second grant for the same service and tool"
            ));
        }
        grants.push(Grant {
            service: grant.service.clone(),
            tool: grant.tool.clone(),
            permission: grant.permission,
        });
    }
    let session = Session {
        id: "0".repeat(32),
        token_hash: "0".repeat(64),
        label: "policy test".into(),
        started_by: "policy test".into(),
        vault: vault.name.clone(),
        services,
        grants,
        ends_unix: NOW + 86_400,
        stopped: false,
        closed_unix: None,
        created_unix: NOW,
    };
    validate_session(config, &session, label)?;
    Ok(Rc::new(session))
}

/// Stored sessions may be empty, but a new session cannot be created empty.
fn validate_session(config: &TrustConfig, session: &Session, label: &str) -> Result<(), String> {
    if session.services.is_empty() {
        return Err(format!(
            "{label}.services: list at least one service in a nonempty vault"
        ));
    }
    check_session_shape(session, config).map_err(|e| format!("{label}: {e}"))
}

fn decide_case(config: &TrustConfig, index: usize, case: Case) -> CaseResult {
    let Case {
        name,
        session,
        method,
        url,
        host,
        path,
        sent_before,
        approved,
        want,
    } = case;
    let rates = policy::seed_rates(config, &session, &method, &host, &path, NOW, sent_before);
    let (verdict, why) = policy::decide(
        config,
        &session,
        Query {
            method: &method,
            host: &host,
            path: &path,
            now: NOW,
            approved,
        },
        &rates,
    );
    let got = agent_routes::check_report(verdict, why, &method, &host, &path);
    let mut failures = Vec::new();
    if got.outcome != want.outcome {
        failures.push(format!(
            "outcome: want {}, got {}",
            want.outcome.as_str(),
            got.outcome.as_str()
        ));
    }
    if let Some(reason) = &want.reason
        && *reason != got.reason
    {
        failures.push(format!("reason: want {reason}, got {}", got.reason));
    }
    if let Some(rule) = &want.rule
        && got.rule.as_ref() != Some(rule)
    {
        failures.push(format!(
            "rule: want {rule}, got {}",
            got.rule.as_deref().unwrap_or("none")
        ));
    }
    CaseResult {
        index,
        name,
        vault: session.vault.clone(),
        url,
        sent_before,
        approved,
        pass: failures.is_empty(),
        want,
        got,
        failures,
    }
}

#[cfg(test)]
mod tests;
