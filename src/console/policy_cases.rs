//! `boopie config check` and `boopie config test`: the trust file checked as
//! startup checks it, and a file of calls run through the policy the proxy
//! uses, each with the outcome it should get.
//!
//! A case's URL goes through the proxy's own target parser, its outcome comes
//! from `policy::decide`, and it is reported as the check route reports one
//! call. Nothing here reads a credential file, asks the secret store, opens a
//! socket, or holds a session token: a case's session is made up for the
//! case, and has none.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::config::{Permission, Source, TrustConfig};
use super::policy::{self, Query, Rates};
use super::sessions::{Grant, Session};
use super::{agent_routes, proxy};
use crate::agent_api::{CheckReport, Outcome};

/// Largest cases file read.
pub const MAX_CASES_FILE: usize = 1024 * 1024;
const MAX_CASES: usize = 10_000;
const MAX_SENT_BEFORE: u64 = 1_000_000;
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
    expect: Outcome,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    rule: Option<String>,
}

/// One case, checked and ready to decide.
struct Case {
    name: String,
    session: Session,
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
        cases: results,
    })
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
        let method = case.method.to_ascii_uppercase();
        if !proxy::proxy_method(&method) {
            return Err(format!(
                "{label}.method: must be GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS"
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
fn build_session(config: &TrustConfig, raw: &RawSession, label: &str) -> Result<Session, String> {
    let Some(vault) = config.vault(&raw.vault) else {
        return Err(format!(
            "{label}.vault: the trust config has no vault named {}",
            raw.vault
        ));
    };
    let services: Vec<String> = match &raw.services {
        Some(list) if list.is_empty() => {
            return Err(format!(
                "{label}.services: list at least one service, or leave it out for every service in the vault"
            ));
        }
        Some(list) => {
            let mut names = Vec::new();
            for name in list {
                if config.service(&vault.name, name).is_none() {
                    return Err(format!(
                        "{label}.services: vault {} has no service named {name}",
                        vault.name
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
                "{glabel}.service: {} is not one of this session's services",
                grant.service
            ));
        }
        if let Some(tool) = &grant.tool {
            let service = config.service(&vault.name, &grant.service);
            if !service.is_some_and(|s| s.tools.iter().any(|t| t.name == *tool)) {
                return Err(format!(
                    "{glabel}.tool: service {} has no tool named {tool}",
                    grant.service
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
    Ok(Session {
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
    })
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
        want,
    } = case;
    let mut rates = Rates::default();
    let rules = policy::rate_rules(config, &session, &method, &host, &path);
    // Past the largest limit that matches, one more forward changes nothing.
    let largest = rules.iter().map(|r| r.max_requests()).max().unwrap_or(0);
    for _ in 0..sent_before.min(largest) {
        let _ = rates.commit(&session.vault, &rules, NOW);
    }
    let (verdict, why) = policy::decide(
        config,
        &session,
        Query {
            method: &method,
            host: &host,
            path: &path,
            now: NOW,
            approved: false,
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
        vault: session.vault,
        url,
        sent_before,
        pass: failures.is_empty(),
        want,
        got,
        failures,
    }
}

#[cfg(test)]
mod tests;
