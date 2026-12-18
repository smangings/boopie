//! Only hash lookups and walks over explicit input before the budget check.
//! In particular, never expand a default service list, repeatedly hash a
//! shared session, or run the console's nested scans during preflight.

use std::collections::{HashMap, HashSet};
use std::num::Saturating;

use super::{Case, RawFile, RawSession, Session, TrustConfig, Vault, build_session, check_case};
use crate::util::clean_text;

const MAX_SESSIONS: usize = 200;
const MAX_WORK: u64 = 50_000_000;
type Units = Saturating<u64>;

#[derive(Default, Clone, Copy)]
struct Patterns {
    tools: Units,
    rules: Units,
    bytes: Units,
    body_rules: Units,
}

struct VaultIndex<'a> {
    vault: &'a Vault,
    tools: HashMap<&'a str, HashSet<&'a str>>,
    hosts: HashMap<&'a str, Patterns>,
}

impl<'a> VaultIndex<'a> {
    fn new(config: &TrustConfig, vault: &'a Vault) -> Self {
        let mut tools = HashMap::new();
        let mut hosts = HashMap::new();
        // Global and vault rules are matched for every service in the vault.
        let shared = config.rules.iter().chain(&vault.rules);
        let shared_rules = Saturating(shared.clone().count() as u64);
        let shared_body = Saturating(shared.clone().filter(|r| r.needs_body()).count() as u64);
        let shared_bytes: Units = shared.map(|r| Saturating(r.path.len() as u64)).sum();
        for service in &vault.services {
            tools.insert(
                service.name.as_str(),
                service.tools.iter().map(|t| t.name.as_str()).collect(),
            );
            // Rules may be scanned both for seeding rates and for the decision.
            let tool_bytes: Units = service
                .tools
                .iter()
                .map(|t| Saturating(t.path.len() as u64))
                .sum();
            let rule_bytes: Units = service
                .rules
                .iter()
                .map(|r| Saturating(r.path.len() as u64))
                .sum();
            hosts.insert(
                service.host.as_str(),
                Patterns {
                    tools: Saturating(service.tools.len() as u64),
                    rules: Saturating(service.rules.len() as u64) + shared_rules,
                    bytes: tool_bytes + (rule_bytes + shared_bytes) * Saturating(2),
                    body_rules: shared_body + Saturating(service.rules.iter().filter(|r| r.needs_body()).count() as u64),
                },
            );
        }
        Self {
            vault,
            tools,
            hosts,
        }
    }

    fn check(&self, raw: &RawSession, label: &str, work: &mut Work) -> Result<(), String> {
        let mut listed = HashSet::new();
        if let Some(names) = &raw.services {
            for name in names {
                if !self.tools.contains_key(name.as_str()) {
                    return Err(format!(
                        "{label}.services: vault {} has no service named {:?}",
                        self.vault.name,
                        clean_text(name, 64)
                    ));
                }
                if !listed.insert(name.as_str()) {
                    return Err(format!("{label}.services: a service is listed twice"));
                }
            }
        }
        let services = Saturating(self.tools.len() as u64);
        let count = raw.listed_count(services);
        if count.0 == 0 {
            return Err(format!(
                "{label}.services: list at least one service in a nonempty vault"
            ));
        }
        // check_session_shape searches the vault for each listed service,
        // then the session, vault and service's tools for each grant.
        work.shape += count * services;
        let mut seen = HashSet::new();
        for (j, grant) in raw.grants.iter().enumerate() {
            let service = grant.service.as_str();
            let Some(tools) = self
                .tools
                .get(service)
                .filter(|_| raw.services.is_none() || listed.contains(service))
            else {
                return Err(format!(
                    "{label}.grants[{j}].service: {:?} is not one of this session's services",
                    clean_text(service, 64)
                ));
            };
            if let Some(tool) = &grant.tool
                && !tools.contains(tool.as_str())
            {
                return Err(format!(
                    "{label}.grants[{j}].tool: service {service} has no tool named {:?}",
                    clean_text(tool, 64)
                ));
            }
            if !seen.insert((service, grant.tool.as_deref())) {
                return Err(format!(
                    "{label}.grants[{j}]: a second grant for the same service and tool"
                ));
            }
            work.shape += count + services + Saturating(tools.len() as u64);
        }
        Ok(())
    }
}

impl RawSession {
    fn listed_count(&self, services: Units) -> Units {
        self.services
            .as_ref()
            .map_or(services, |list| Saturating(list.len() as u64))
    }
}

#[derive(Default)]
struct Work {
    shape: Units,
    lookup: Units,
    membership: Units,
    matching: Units,
    grants: Units,
    report: Units,
}

impl Work {
    fn charge_case(
        &mut self,
        vaults: Units,
        vault: &VaultIndex<'_>,
        session: &RawSession,
        case: &Case<'_>,
    ) {
        let services = Saturating(vault.tools.len() as u64);
        self.lookup += Saturating(2) * (vaults + services);
        self.membership += session.listed_count(services);
        let Some(&patterns) = vault.hosts.get(case.host.as_str()) else {
            return;
        };
        let Patterns {
            tools,
            rules,
            bytes,
            body_rules,
        } = patterns;
        if let Some(body) = &case.raw.body {
            // One parse and a candidate scan, plus bounded pointer, scalar
            // and rule-key comparisons for each body predicate.
            self.matching += Saturating(body.len() as u64)
                + bytes * Saturating(case.path.len() as u64 + 1)
                + rules * Saturating(7)
                + body_rules * Saturating(4096);
        }
        // Charge all patterns even when the method or an earlier step
        // excludes them. There are at most seven distinct methods per list.
        let methods = tools
            + rules
            + if case.raw.sent_before > 0 {
                rules
            } else {
                Saturating(0)
            };
        let rows = (Saturating(case.path.len() as u64) + Saturating(1)) * bytes;
        self.matching +=
            (rows + Saturating(7) * methods) * Saturating(if case.raw.approved { 2 } else { 1 });
        self.grants += Saturating(session.grants.len() as u64) * (tools + Saturating(1));
        self.report += tools + rules;
    }

    fn check(&self) -> Result<(), String> {
        let terms = [
            ("session validation", self.shape),
            ("vault and host lookup", self.lookup),
            ("service membership", self.membership),
            ("pattern matching", self.matching),
            ("grant matching", self.grants),
            ("report and coverage", self.report),
        ];
        let total: Units = terms.iter().map(|(_, units)| *units).sum();
        if total.0 > MAX_WORK {
            let (largest, _) = terms
                .into_iter()
                .max_by_key(|(_, units)| *units)
                .expect("work terms");
            return Err(format!(
                "cases file: needs about {total} work units, the limit is {MAX_WORK}; largest term: {largest}; split the file"
            ));
        }
        Ok(())
    }
}

/// Resolve session references to small indices. Hashing an inline session
/// costs only its own input bytes. Omitted sessions reuse the top-level ID.
pub(super) fn prepare<'a>(
    config: &TrustConfig,
    raw: &'a RawFile,
) -> Result<(Vec<Session>, Vec<Case<'a>>), String> {
    let vaults: HashMap<_, _> = config
        .vaults
        .iter()
        .map(|v| (v.name.as_str(), VaultIndex::new(config, v)))
        .collect();
    let mut work = Work::default();
    let mut ids = HashMap::new();
    let mut plans = Vec::new();
    let mut register = |session: &'a RawSession, label: String| -> Result<usize, String> {
        if let Some(&id) = ids.get(session) {
            return Ok(id);
        }
        if plans.len() >= MAX_SESSIONS {
            return Err(format!(
                "cases file: at most {MAX_SESSIONS} distinct sessions; split the file"
            ));
        }
        let vault = vaults.get(session.vault.as_str()).ok_or_else(|| {
            format!(
                "{label}.vault: the trust config has no vault named {:?}",
                clean_text(&session.vault, 64)
            )
        })?;
        // The console's shape check also looks up the vault once.
        work.lookup += Saturating(vaults.len() as u64);
        vault.check(session, &label, &mut work)?;
        let id = plans.len();
        ids.insert(session, id);
        plans.push((vault, session, label));
        Ok(id)
    };
    let shared = raw
        .session
        .as_ref()
        .map(|s| register(s, "session".into()))
        .transpose()?;
    let mut cases = Vec::with_capacity(raw.cases.len());
    for (i, case) in raw.cases.iter().enumerate() {
        let label = format!("cases[{i}]");
        let session = match &case.session {
            Some(own) => register(own, format!("{label}.session"))?,
            None => shared.ok_or_else(|| {
                format!("{label}.session: required, here or at the top of the file")
            })?,
        };
        cases.push(check_case(case, &label, session)?);
    }
    for case in &cases {
        let (vault, session, _) = &plans[case.session];
        work.charge_case(Saturating(vaults.len() as u64), vault, session, case);
    }
    work.check()?;
    let sessions = plans
        .into_iter()
        .map(|(vault, session, label)| build_session(config, vault.vault, session, &label))
        .collect::<Result<_, _>>()?;
    Ok((sessions, cases))
}

#[cfg(test)]
mod tests {
    use super::super::parse_cases;
    use super::super::tests::{example, one_case};
    use super::*;

    #[test]
    fn each_work_term_counts_its_scans() {
        let config = example();
        let vault = VaultIndex::new(&config, &config.vaults[0]);
        let input = one_case(
            r#"
            {"method":"GET","url":"http://api.example.com:80/%61?q=ignored","expect":"deny"},
            {"method":"POST","url":"http://api.example.com/abc","sent_before":1,"approved":true,"expect":"deny"},
            {"method":"GET","url":"http://other.example.com/abc","expect":"deny"}
        "#,
        );
        let raw = parse_cases(input.as_bytes()).expect("cases");
        let session = serde_json::from_str(
            r#"{"vault":"agents","services":["example-api","example-bot"],"grants":[
            {"service":"example-api","tool":"read","permission":"approval"},
            {"service":"example-bot","permission":"never"}]}"#,
        )
        .expect("session");
        let mut work = Work::default();
        vault
            .check(&session, "session", &mut work)
            .expect("session");
        for case in &raw.cases {
            let checked = check_case(case, "case", 0).expect("case");
            work.charge_case(Saturating(1), &vault, &session, &checked);
        }
        // Six services in the vault.
        assert_eq!(work.shape.0, 2 * 6 + 2 * (2 + 6 + 2));
        assert_eq!(work.lookup.0, 3 * 2 * (1 + 6));
        assert_eq!(work.membership.0, 3 * 2);
        // Two /v1/* tools, /admin/* and /v1/* rules, and one `*` rule each
        // at the top of the file and on the vault. Last host has no service.
        let bytes = (5 + 5) + 2 * (8 + 5 + 1 + 1);
        assert_eq!(
            work.matching.0,
            3 * bytes + 7 * (2 + 4) + 2 * (5 * bytes + 7 * (2 + 2 * 4))
        );
        assert_eq!(work.grants.0, 2 * 2 * (2 + 1));
        assert_eq!(work.report.0, 2 * (2 + 4));
    }

    #[test]
    fn charges_and_total_saturate_instead_of_wrapping() {
        let config = example();
        let vault = VaultIndex::new(&config, &config.vaults[0]);
        let raw = parse_cases(super::super::tests::CASES).expect("cases");
        let case = check_case(&raw.cases[0], "case", 0).expect("case");
        let mut work = Work::default();
        work.charge_case(
            Saturating(u64::MAX),
            &vault,
            raw.session.as_ref().expect("session"),
            &case,
        );
        assert_eq!(work.lookup.0, u64::MAX);
        let err = work.check().expect_err("over limit");
        assert!(err.contains(&u64::MAX.to_string()), "{err}");
    }
}
