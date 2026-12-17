//! `boopie config check` and `boopie config test`, for the operator.
//!
//! Both read the trust file, from `--config` or `BOOPIE_CONFIG`, and nothing
//! else of a deployment: no credential file, no secret store, no state
//! directory, and no running boopie. So they run the same on a laptop and in
//! CI. `config test` also reads a cases file. See `console::policy_cases`.
//!
//! Output is `-o/--output json|table|tsv|none`, as for the agent commands: a
//! table at a terminal, JSON otherwise. Exit codes are [`exit`].

use std::fs::File;
use std::io::Read;

use serde::Serialize;

use crate::agent_cli::{Format, Ran, grid, json_line, permission_text, tsv};
use crate::console::TrustConfig;
use crate::console::policy_cases::{self, CaseResult, CasesReport, ConfigSummary, MAX_CASES_FILE};
use crate::util::clean_text;

/// Exit codes for `boopie config`. 0 and 2 mean what they mean for the agent
/// commands.
pub mod exit {
    pub const OK: u8 = 0;
    /// The trust file or the cases file cannot be read, or is not valid.
    pub const INVALID: u8 = 1;
    pub const USAGE: u8 = 2;
    /// `config test`: a case failed or required coverage is missing.
    pub const CASE_FAILED: u8 = 4;
}

/// The trust file path when `--config` is not given. The console reads the
/// same variable at startup.
pub const CONFIG_VAR: &str = "BOOPIE_CONFIG";

/// The trust config parser refuses anything larger, so one byte more is
/// enough to read.
const MAX_TRUST_FILE: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Check,
    Test {
        cases: String,
        require_coverage: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub command: Command,
    pub config: Option<String>,
    pub format: Option<Format>,
}

/// Parse the words after `boopie config`. Options may come before or after
/// the cases file, as `--config PATH` or `--config=PATH`.
pub fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("config needs check or test".into());
    };
    let mut format = None;
    let mut config = None;
    let mut require_coverage = false;
    let mut words = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        i += 1;
        if arg == "--require-coverage" && sub == "test" {
            if require_coverage {
                return Err("give --require-coverage once".into());
            }
            require_coverage = true;
            continue;
        }
        let (key, inline) = match arg.split_once('=') {
            Some((key, value)) if key.starts_with("--") => (key, Some(value)),
            _ => (arg, None),
        };
        if !matches!(key, "-o" | "--output" | "--config") {
            if arg.starts_with('-') && arg.len() > 1 {
                return Err(format!("unknown option {}", clean_text(arg, 64)));
            }
            words.push(arg.to_string());
            continue;
        }
        let value = match inline {
            Some(value) => value.to_string(),
            None => {
                let value = rest
                    .get(i)
                    .ok_or_else(|| format!("{key} needs a value"))?
                    .clone();
                i += 1;
                value
            }
        };
        if key == "--config" {
            if config.is_some() {
                return Err("give --config once".into());
            }
            if value.is_empty() {
                return Err("--config needs a path".into());
            }
            config = Some(value);
        } else {
            if format.is_some() {
                return Err("give --output once".into());
            }
            format = Some(Format::parse(&value).ok_or_else(|| {
                format!(
                    "--output must be json, table, tsv, or none, not {}",
                    clean_text(&value, 32)
                )
            })?);
        }
    }
    let command = match (sub.as_str(), words.as_slice()) {
        ("check", []) => Command::Check,
        ("check", _) => return Err("config check takes no file; use config test CASES".into()),
        ("test", [cases]) => Command::Test {
            cases: cases.clone(),
            require_coverage,
        },
        ("test", _) => return Err("config test needs one CASES file".into()),
        (other, _) => {
            return Err(format!(
                "unknown config command {}; use check or test",
                clean_text(other, 32)
            ));
        }
    };
    Ok(Parsed {
        command,
        config,
        format,
    })
}

/// Run one `boopie config` command. `env_config` is `BOOPIE_CONFIG`, used
/// when `--config` is not given.
pub fn run_command(parsed: &Parsed, env_config: Option<String>, format: Format) -> Ran {
    let (code, stdout, stderr) = match parsed.config.clone().or(env_config) {
        None => fail(
            exit::USAGE,
            &format!("give --config PATH or set {CONFIG_VAR}"),
        ),
        Some(path) => match &parsed.command {
            Command::Check => check(&path, format),
            Command::Test {
                cases,
                require_coverage,
            } => test(&path, cases, format, *require_coverage),
        },
    };
    Ran {
        code,
        stdout,
        stderr,
    }
}

fn fail(code: u8, message: &str) -> (u8, String, String) {
    // Parser diagnostics can contain arbitrary input, including terminal escapes.
    (
        code,
        String::new(),
        format!("boopie: {}\n", clean_text(message, 1024)),
    )
}

/// JSON already escapes ASCII controls below 0x20. Escape the remaining
/// terminal controls and line separators without changing the decoded data.
fn report_json(value: &impl Serialize) -> String {
    let json = json_line(value);
    let unsafe_char = |c| matches!(c, '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}');
    if !json.contains(unsafe_char) {
        return json;
    }
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if unsafe_char(c) {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn shown(path: &str) -> String {
    clean_text(path, 200)
}

/// At most `limit` bytes of `path`. A longer file is cut there, and the
/// parser it goes to refuses it for its size.
fn read_limited(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let cannot = |e: std::io::Error| format!("{}: cannot read ({})", shown(path), e.kind());
    let file = File::open(path).map_err(cannot)?;
    let mut bytes = Vec::new();
    file.take(limit as u64)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    Ok(bytes)
}

fn load_config(path: &str) -> Result<TrustConfig, String> {
    let bytes = read_limited(path, MAX_TRUST_FILE + 1)?;
    TrustConfig::parse(&bytes).map_err(|e| format!("{}: {e}", shown(path)))
}

// ---- check -----------------------------------------------------------------

#[derive(Serialize)]
struct CheckOutput<'a> {
    config: &'a str,
    #[serde(flatten)]
    summary: &'a ConfigSummary,
}

fn check(path: &str, format: Format) -> (u8, String, String) {
    let config = match load_config(path) {
        Ok(config) => config,
        Err(e) => return fail(exit::INVALID, &e),
    };
    let summary = policy_cases::summarize(&config);
    let stdout = match format {
        Format::Json => report_json(&CheckOutput {
            config: path,
            summary: &summary,
        }),
        Format::Table => check_table(path, &summary),
        Format::Tsv => check_tsv(&summary),
        Format::None => String::new(),
    };
    (exit::OK, stdout, String::new())
}

fn check_table(path: &str, summary: &ConfigSummary) -> String {
    let mut rows = vec![
        [
            "VAULT",
            "SERVICE",
            "HOST",
            "SCHEME",
            "PERMISSION",
            "TOOLS",
            "RULES",
            "CREDENTIAL",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    let mut services = 0;
    for vault in &summary.vaults {
        for service in &vault.services {
            services += 1;
            let source = match service.credential.source {
                "file" => "file",
                _ => "secret",
            };
            rows.push(vec![
                vault.name.clone(),
                service.name.clone(),
                service.host.clone(),
                service.scheme.clone(),
                permission_text(service.permission),
                service.tools.to_string(),
                service.rules.to_string(),
                format!("{source} {}", service.credential.name),
            ]);
        }
    }
    let mut out = grid(&rows);
    out.push('\n');
    out.push_str(&format!(
        "{} is valid: {} {}, {} {}\n",
        shown(path),
        summary.vaults.len(),
        plural(summary.vaults.len(), "vault", "vaults"),
        services,
        plural(services, "service", "services"),
    ));
    if !summary.credential_files.is_empty() {
        out.push_str(&format!(
            "startup reads these credential files: {}\n",
            summary.credential_files.join(", ")
        ));
    }
    if !summary.secrets.is_empty() {
        out.push_str(&format!(
            "startup needs the secret store, for: {}\n",
            summary.secrets.join(", ")
        ));
    }
    out
}

fn check_tsv(summary: &ConfigSummary) -> String {
    let mut rows = vec![
        [
            "vault",
            "service",
            "host",
            "scheme",
            "permission",
            "tools",
            "rules",
            "credential_source",
            "credential_name",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    for vault in &summary.vaults {
        for service in &vault.services {
            rows.push(vec![
                vault.name.clone(),
                service.name.clone(),
                service.host.clone(),
                service.scheme.clone(),
                permission_text(service.permission),
                service.tools.to_string(),
                service.rules.to_string(),
                service.credential.source.to_string(),
                service.credential.name.clone(),
            ]);
        }
    }
    tsv(&rows)
}

fn plural(n: usize, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

// ---- test ------------------------------------------------------------------

#[derive(Serialize)]
struct TestOutput<'a> {
    config: &'a str,
    cases_file: &'a str,
    #[serde(flatten)]
    report: &'a CasesReport,
}

fn test(path: &str, cases: &str, format: Format, require_coverage: bool) -> (u8, String, String) {
    let config = match load_config(path) {
        Ok(config) => config,
        Err(e) => return fail(exit::INVALID, &e),
    };
    let bytes = match read_limited(cases, MAX_CASES_FILE + 1) {
        Ok(bytes) => bytes,
        Err(e) => return fail(exit::INVALID, &e),
    };
    let report = match policy_cases::run_cases(&config, &bytes) {
        Ok(report) => report,
        Err(e) => return fail(exit::INVALID, &format!("{}: {e}", shown(cases))),
    };
    let coverage_failed = require_coverage && !report.uncovered.is_empty();
    let code = if report.failed == 0 && !coverage_failed {
        exit::OK
    } else {
        exit::CASE_FAILED
    };
    let stdout = match format {
        Format::Json => report_json(&TestOutput {
            config: path,
            cases_file: cases,
            report: &report,
        }),
        Format::Table => test_table(&report, coverage_failed),
        Format::Tsv => test_tsv(&report),
        Format::None => String::new(),
    };
    (code, stdout, String::new())
}

fn call_text(case: &CaseResult) -> String {
    let mut call = format!("{} {}", case.got.method, case.url);
    if case.sent_before > 0 {
        call.push_str(&format!(" after {}", case.sent_before));
    }
    if case.approved {
        call.push_str(" (approved)");
    }
    call
}

fn label(case: &CaseResult) -> String {
    let index = format!("cases[{}]", case.index);
    if case.name == index {
        index
    } else {
        format!("{index} {}", case.name)
    }
}

fn test_table(report: &CasesReport, coverage_failed: bool) -> String {
    let mut rows = vec![
        [
            "RESULT", "CASE", "CALL", "WANT", "GOT", "STEP", "REASON", "RULE",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    for case in &report.cases {
        rows.push(vec![
            if case.pass { "pass" } else { "FAIL" }.to_string(),
            case.name.clone(),
            call_text(case),
            case.want.outcome.as_str().to_string(),
            case.got.outcome.as_str().to_string(),
            case.got.step.to_string(),
            case.got.reason.clone(),
            case.got.rule.clone().unwrap_or_default(),
        ]);
    }
    let mut out = grid(&rows);
    out.push('\n');
    for case in report.cases.iter().filter(|case| !case.pass) {
        out.push_str(&format!(
            "FAIL {}: {}\n",
            clean_text(&label(case), 200),
            clean_text(&case.failures.join("; "), 400)
        ));
    }
    for gap in &report.uncovered {
        out.push_str(&format!("uncovered: {gap}\n"));
    }
    if report.failed == 0 {
        out.push_str(&format!(
            "all {} {} passed\n",
            report.total,
            plural(report.total, "case", "cases")
        ));
    } else {
        out.push_str(&format!(
            "{} of {} {} failed\n",
            report.failed,
            report.total,
            plural(report.total, "case", "cases")
        ));
    }
    if coverage_failed {
        out.push_str("FAIL: required coverage is incomplete\n");
    }
    out
}

fn test_tsv(report: &CasesReport) -> String {
    let mut rows = vec![
        [
            "result",
            "index",
            "name",
            "method",
            "url",
            "sent_before",
            "approved",
            "want",
            "outcome",
            "step",
            "reason",
            "rule",
            "service",
            "failures",
        ]
        .map(str::to_string)
        .to_vec(),
    ];
    for case in &report.cases {
        rows.push(vec![
            if case.pass { "pass" } else { "fail" }.to_string(),
            case.index.to_string(),
            case.name.clone(),
            case.got.method.clone(),
            case.url.clone(),
            case.sent_before.to_string(),
            case.approved.to_string(),
            case.want.outcome.as_str().to_string(),
            case.got.outcome.as_str().to_string(),
            case.got.step.to_string(),
            case.got.reason.clone(),
            case.got.rule.clone().unwrap_or_default(),
            case.got.service.clone().unwrap_or_default(),
            case.failures.join("; "),
        ]);
    }
    for gap in &report.uncovered {
        let mut row = vec![String::new(); rows[0].len()];
        row[0] = "uncovered".into();
        row[2] = gap.clone();
        rows.push(row);
    }
    tsv(&rows)
}

#[cfg(test)]
mod tests;
