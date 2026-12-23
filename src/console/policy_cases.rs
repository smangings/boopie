//! `boopie config check` and `boopie config test`: the trust file checked as
//! startup checks it, and a file of calls run through the policy the proxy
//! uses, each with the outcome it should get.
//!
//! A case's URL goes through the proxy's own target parser, its outcome comes
//! from `policy::decide`, and it is reported as the check route reports one
//! call. Nothing here reads a credential file, asks the secret store, opens a
//! socket, or holds a session token: a case's session is made up for the
//! case, and has none.

mod preflight;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::config::{Permission, Source, TrustConfig, Vault};
use super::policy::{self, Query};
use super::sessions::{Grant, Session, check_session_shape};
use super::{agent_routes, proxy};
use crate::agent_api::{CheckReport, Outcome};
use crate::secrets::valid_name;
use crate::util::is_display_control;

/// Largest cases file read.
pub const MAX_CASES_FILE: usize = 1024 * 1024;
const MAX_CASES: usize = 10_000;
const MAX_SENT_BEFORE: u64 = 1_000_000;
const MAX_TOOL_NAMES: usize = 250_000;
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

/// A credential source and name, or `canary` and its action for a decoy.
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
                    let (source, name) = match &service.auth {
                        super::config::ServiceAuth::Canary(action) => (
                            "canary",
                            match action {
                                crate::canary::Canary::Alert => "alert".into(),
                                crate::canary::Canary::Kill => "kill".into(),
                            },
                        ),
                        super::config::ServiceAuth::Credential(credential) => {
                            let name = match &credential.source {
                                Source::File(name) => {
                                    files.push(name.clone());
                                    name.clone()
                                }
                                Source::SecretStore(name) => {
                                    secrets.push(name.clone());
                                    name.clone()
                                }
                                Source::OAuth(app) => app.clone(),
                                Source::Mint(issuer) => {
                                    match issuer.key() {
                                        super::issuer::Key::Secret(name) => {
                                            secrets.push(name.clone())
                                        }
                                        super::issuer::Key::ValueFile(name) => {
                                            files.push(name.clone())
                                        }
                                    }
                                    issuer.kind().into()
                                }
                            };
                            (credential.source_kind(), name)
                        }
                    };
                    ServiceSummary {
                        name: service.name.clone(),
                        host: service.host.clone(),
                        scheme: service.scheme.clone(),
                        permission: service.effective_permission(service.permission),
                        tools: service.tools.len(),
                        rules: service.rules.len(),
                        credential: CredentialName { source, name },
                    }
                })
                .collect(),
        })
        .collect();
    for vault in &config.vaults {
        for key in &vault.ssh_keys {
            match &key.source {
                Source::File(name) => files.push(name.clone()),
                Source::SecretStore(name) => secrets.push(name.clone()),
                Source::OAuth(_) | Source::Mint(_) => {}
            }
        }
    }
    // Startup also reads each OAuth app's client secret.
    for app in &config.oauth_apps {
        match &app.client_secret {
            Some(Source::File(name)) => files.push(name.clone()),
            Some(Source::SecretStore(name)) => secrets.push(name.clone()),
            Some(Source::OAuth(_) | Source::Mint(_)) | None => {}
        }
    }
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
    for rule in &config.rules {
        gaps.insert(format!("global-rule/{}", rule.name));
    }
    for vault in &config.vaults {
        for rule in &vault.rules {
            gaps.insert(format!("{}/vault-rule/{}", vault.name, rule.name));
        }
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
                // A global or vault rule can share a service rule's name.
                match case.got.rule_scope.as_deref() {
                    Some("global") => gaps.remove(&format!("global-rule/{rule}")),
                    Some("vault") => gaps.remove(&format!("{}/vault-rule/{rule}", case.vault)),
                    _ => gaps.remove(&format!("{key}/service-rule/{rule}")),
                };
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

#[derive(Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
struct RawSession {
    vault: String,
    #[serde(default)]
    services: Option<Vec<String>>,
    #[serde(default)]
    grants: Vec<RawGrant>,
}

#[derive(Deserialize, PartialEq, Eq, Hash)]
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
    #[serde(default, deserialize_with = "super::config::present")]
    body: Option<String>,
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
struct Case<'a> {
    raw: &'a RawCase,
    session: usize,
    host: String,
    path: String,
}

/// Check every case in `bytes` against `config`, then decide each one. A
/// case that cannot be run (an unknown vault, a URL the proxy would refuse)
/// fails the whole file with its location, before any case is decided.
pub fn run_cases(config: &TrustConfig, bytes: &[u8]) -> Result<CasesReport, String> {
    let raw = parse_cases(bytes)?;
    let (sessions, cases) = preflight::prepare(config, &raw)?;
    let mut results = Vec::with_capacity(cases.len());
    let mut tool_names = 0usize;
    for (index, case) in cases.into_iter().enumerate() {
        let result = decide_case(config, &sessions[case.session], index, case);
        tool_names = tool_names.saturating_add(result.got.tools.len());
        if tool_names > MAX_TOOL_NAMES {
            return Err(format!(
                "cases file: report exceeds {MAX_TOOL_NAMES} matched tool names; split the file"
            ));
        }
        results.push(result);
    }
    let passed = results.iter().filter(|r| r.pass).count();
    Ok(CasesReport {
        total: results.len(),
        passed,
        failed: results.len() - passed,
        uncovered: uncovered(config, &results),
        cases: results,
    })
}

fn parse_cases(bytes: &[u8]) -> Result<RawFile, String> {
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
    Ok(raw)
}

fn check_case<'a>(case: &'a RawCase, label: &str, session: usize) -> Result<Case<'a>, String> {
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
    if !proxy::proxy_method(&case.method) {
        return Err(format!(
            "{label}.method: must be one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, in upper case as the proxy reads it"
        ));
    }
    let (host, path) = proxy::call_target(&case.url).map_err(|e| format!("{label}.url: {e}"))?;
    if case.sent_before > MAX_SENT_BEFORE {
        return Err(format!(
            "{label}.sent_before: must be at most {MAX_SENT_BEFORE}"
        ));
    }
    Ok(Case {
        raw: case,
        session,
        host,
        path,
    })
}

/// A session as the admin page would make it, open at [`NOW`], with no
/// token. Leaving out `services` lists every service in the vault.
fn build_session(
    config: &TrustConfig,
    vault: &Vault,
    raw: &RawSession,
    label: &str,
) -> Result<Session, String> {
    let services = raw
        .services
        .clone()
        .unwrap_or_else(|| vault.services.iter().map(|s| s.name.clone()).collect());
    let grants = raw
        .grants
        .iter()
        .map(|grant| Grant {
            service: grant.service.clone(),
            tool: grant.tool.clone(),
            permission: grant.permission,
            // A case's grants are current: bind them to the service as it is now.
            basis: vault
                .services
                .iter()
                .find(|s| s.name == grant.service)
                .map(|s| s.basis.clone()),
        })
        .collect();
    let session = Session {
        id: "0".repeat(32),
        token_hash: "0".repeat(64),
        machine_id: None,
        process_bound: false,
        spend: None,
        label: "policy test".into(),
        started_by: "policy test".into(),
        vault: vault.name.clone(),
        services,
        ssh_keys: Vec::new(),
        grants,
        ends_unix: NOW + 86_400,
        stopped: false,
        closed_unix: None,
        created_unix: NOW,
    };
    validate_session(config, &session, label)?;
    Ok(session)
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

fn decide_case(
    config: &TrustConfig,
    session: &Session,
    index: usize,
    case: Case<'_>,
) -> CaseResult {
    let Case {
        raw, host, path, ..
    } = case;
    let method = raw.method.as_str();
    let want = Want {
        outcome: raw.expect,
        reason: raw.reason.clone(),
        rule: raw.rule.clone(),
    };
    let mut query = Query {
        method,
        host: &host,
        path: &path,
        now: NOW,
        approved: raw.approved,
        standing: false,
        evidence: None,
    };
    let evidence = raw.body.as_ref().map(|body| {
        policy::inspect(
            config,
            session,
            query,
            super::body::Input {
                bytes: body.as_bytes(),
                json: true,
                has_query: raw.url.split_once('?').is_some_and(|(_, q)| !q.is_empty()),
            },
        )
    });
    query.evidence = evidence.as_ref();
    let rates = policy::seed_rates(config, session, query, raw.sent_before);
    let (verdict, why) = policy::decide(config, session, query, Some(&rates));
    let got = agent_routes::check_report(verdict, why, method, &host, &path);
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
        name: raw
            .name
            .clone()
            .unwrap_or_else(|| format!("cases[{index}]")),
        vault: session.vault.clone(),
        url: raw.url.clone(),
        sent_before: raw.sent_before,
        approved: raw.approved,
        pass: failures.is_empty(),
        want,
        got,
        failures,
    }
}

#[cfg(test)]
mod tests;
