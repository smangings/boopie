use super::*;
use crate::agent_api::CHECK_ROUTE;
use crate::console::{Console, OpenOpts};
use crate::testutil::temp_dir;

const TRUST: &[u8] = include_bytes!("../../../examples/trust.json");
pub(super) const CASES: &[u8] = include_bytes!("../../../examples/policy-tests.json");

pub(super) fn example() -> TrustConfig {
    TrustConfig::parse(TRUST).expect("example trust file")
}

pub(super) fn one_case(case: &str) -> String {
    format!(r#"{{"session":{{"vault":"agents"}},"cases":[{case}]}}"#)
}

fn run_one(case: &str) -> CaseResult {
    let report = run_cases(&example(), one_case(case).as_bytes()).expect("cases");
    assert_eq!(report.total, 1);
    report.cases.into_iter().next().expect("one case")
}

#[test]
fn the_example_cases_pass_against_the_example_trust_file() {
    let report = run_cases(&example(), CASES).expect("example cases");
    let failed: Vec<_> = report.cases.iter().filter(|c| !c.pass).collect();
    assert!(failed.is_empty(), "{failed:#?}");
    assert_eq!(report.total, 20);
    assert_eq!((report.passed, report.failed), (20, 0));
    assert!(report.uncovered.is_empty(), "{:?}", report.uncovered);
    let limited = report
        .cases
        .iter()
        .find(|c| c.got.outcome == Outcome::RateLimited)
        .expect("a rate-limited case");
    assert_eq!(limited.got.rule.as_deref(), Some("writes-per-minute"));
    assert_eq!(limited.got.retry_after, Some(60));
    assert_eq!(limited.got.step, 4);
}

#[test]
fn a_case_lists_each_way_it_missed() {
    let case = run_one(
        r#"{"name":"admin is open","method":"GET","url":"http://api.example.com/admin/users",
            "expect":"allow","reason":"tool_permission","rule":"other"}"#,
    );
    assert!(!case.pass);
    assert_eq!(case.got.outcome, Outcome::Deny);
    assert_eq!(
        case.failures,
        vec![
            "outcome: want allow, got deny".to_string(),
            "reason: want tool_permission, got block_rule".to_string(),
            "rule: want other, got no-admin".to_string(),
        ]
    );
    let case = run_one(
        r#"{"method":"GET","url":"http://api.example.com/v1/items","expect":"allow","rule":"no-admin"}"#,
    );
    assert_eq!(case.failures, vec!["rule: want no-admin, got none"]);
    assert_eq!(case.name, "cases[0]");

    let both = one_case(
        r#"{"method":"GET","url":"http://api.example.com/v1/items","expect":"allow"},
           {"method":"GET","url":"http://api.example.com/v1/items","expect":"deny"}"#,
    );
    let report = run_cases(&example(), both.as_bytes()).expect("cases");
    assert_eq!((report.total, report.passed, report.failed), (2, 1, 1));
    assert!(report.cases[0].pass && !report.cases[1].pass);
}

#[test]
fn a_lower_case_method_is_rejected_as_on_the_wire() {
    let cases = one_case(
        r#"{"method":"post","url":"http://api.example.com/v1/items","expect":"approval"}"#,
    );
    let err = run_cases(&example(), cases.as_bytes()).expect_err("lowercase method");
    assert!(
        err.starts_with("cases[0].method:") && err.contains("upper case"),
        "{err}"
    );
}

#[test]
fn queries_and_paths_are_read_as_the_proxy_reads_them() {
    let case = run_one(
        r#"{"method":"POST","url":"http://api.example.com/v1/items?draft=1","expect":"approval"}"#,
    );
    assert!(case.pass, "{case:#?}");
    assert_eq!(case.got.method, "POST");
    assert_eq!(case.got.path, "/v1/items");
    let case = run_one(
        r#"{"method":"GET","url":"http://api.example.com:80/v1/file%2etxt","expect":"allow"}"#,
    );
    assert!(case.pass, "{case:#?}");
    assert_eq!(case.got.host, "api.example.com");
    assert_eq!(case.got.path, "/v1/file.txt");
}

#[test]
fn sent_before_spends_the_vaults_rate_rules() {
    let cfg = TrustConfig::parse(
        br#"{"vaults":[{"name":"a","services":[{"name":"s","host":"api.example.com","scheme":"https",
            "credential":{"header":"authorization","value_file":"tok"},"permission":"always",
            "rules":[{"name":"daily","methods":["GET"],"path":"/v1/*","action":"rate_limit","max_requests":1,"window_secs":86400}]}]}]}"#,
    )
    .expect("config");
    let run = |sent: u64, url: &str| {
        let json = format!(
            r#"{{"session":{{"vault":"a"}},"cases":[{{"method":"GET","url":"{url}","sent_before":{sent},"expect":"allow"}}]}}"#
        );
        run_cases(&cfg, json.as_bytes()).expect("cases").cases[0]
            .got
            .clone()
    };
    assert_eq!(
        run(0, "http://api.example.com/v1/a").outcome,
        Outcome::Allow
    );
    let spent = run(1, "http://api.example.com/v1/a");
    assert_eq!(spent.outcome, Outcome::RateLimited);
    assert_eq!(spent.retry_after, Some(86_400));
    // Past the limit, one more changes nothing.
    assert_eq!(
        run(1_000_000, "http://api.example.com/v1/a").outcome,
        Outcome::RateLimited
    );
    // A call the rule does not match is not counted against it.
    assert_eq!(
        run(5, "http://api.example.com/other").outcome,
        Outcome::Allow
    );
}

fn many_services(count: usize) -> TrustConfig {
    let services: Vec<_> = (0..count).map(|i| serde_json::json!({
        "name":format!("s{i}"), "host":format!("h{i}"), "scheme":"https", "permission":"always",
        "credential":{"header":"x","value_file":"t"}
    })).collect();
    let trust = serde_json::json!({"vaults":[{"name":"v","services":services}]});
    TrustConfig::parse(trust.to_string().as_bytes()).expect("many services")
}

fn repeated_sessions(count: usize) -> String {
    let call = r#"{"session":{"vault":"v"},"method":"GET","url":"http://h0/","expect":"allow"}"#;
    format!(r#"{{"cases":[{}]}}"#, vec![call; count].join(","))
}

#[test]
fn repeated_session_is_expanded_and_checked_only_once() {
    let config = many_services(900);
    let input = repeated_sessions(4000);
    let raw = parse_cases(input.as_bytes()).expect("suite");
    let (sessions, cases) = preflight::prepare(&config, &raw).expect("plan");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].services.len(), 900);
    assert!(cases.iter().all(|c| c.session == 0));
    assert_eq!(
        run_cases(&config, input.as_bytes()).expect("report").passed,
        4000
    );
}

#[test]
fn distinct_sessions_and_validation_work_are_bounded_before_expansion() {
    let config = many_services(1800);
    let err =
        run_cases(&config, repeated_sessions(MAX_CASES).as_bytes()).expect_err("scaled suite");
    assert!(err.contains("vault and host lookup"), "{err}");
    let cases: Vec<_> = (0..201).map(|i| serde_json::json!({
        "session":{"vault":"v","grants":[{"service":format!("s{i}"),"permission":"always"}]},
        "method":"GET","url":"http://h0/","expect":"allow"
    })).collect();
    let run = |n: usize| {
        let input = serde_json::json!({"cases":&cases[..n]});
        run_cases(&config, input.to_string().as_bytes()).expect_err("too many sessions or checks")
    };
    assert!(run(201).contains("200 distinct sessions"));
    assert!(run(200).contains("session validation"));
}

#[test]
fn grant_scans_and_report_amplification_have_independent_limits() {
    for (count, width, grants, n, expected) in [
        (900, 4, true, 4000, "grant matching"),
        (4000, 4, true, MAX_CASES, "grant matching"),
        (900, 60, false, MAX_CASES, "pattern matching"),
        (900, 60, false, 4000, "250000 matched tool names"),
    ] {
        let tools: Vec<_> = (0..count)
            .map(|i| {
                serde_json::json!({
                    "name":format!("{i:0width$}"),"path":"*","permission":"always"
                })
            })
            .collect();
        let mut session = serde_json::json!({"vault":"v"});
        if grants {
            session["grants"] = tools
                .iter()
                .map(|tool| {
                    serde_json::json!({
                        "service":"s", "tool":tool["name"], "permission":"always"
                    })
                })
                .collect();
        }
        let trust = serde_json::json!({"vaults":[{"name":"v","services":[{
            "name":"s","host":"h","scheme":"https","permission":"always",
            "credential":{"header":"x","value_file":"t"},"tools":tools
        }]}]});
        let config = TrustConfig::parse(trust.to_string().as_bytes()).expect("many tools");
        let case = r#"{"method":"GET","url":"http://h/","expect":"allow"}"#;
        let input = format!(
            r#"{{"session":{session},"cases":[{}]}}"#,
            vec![case; n].join(",")
        );
        let err = run_cases(&config, input.as_bytes()).expect_err("over budget");
        assert!(err.contains(expected), "{err}");
    }
}

#[test]
fn a_large_ordinary_suite_fits_the_budget() {
    let case = r#"{"method":"GET","url":"http://api.example.com/v1/items","expect":"allow"}"#;
    let cases = one_case(&vec![case; 2_000].join(","));
    let report = run_cases(&example(), cases.as_bytes()).expect("ordinary suite");
    assert_eq!(report.passed, 2_000);
}

#[test]
fn a_step_one_refusal_does_not_cover_the_service() {
    let input = one_case(
        r#"{"session":{"vault":"agents","services":["example-api"]},
        "method":"GET","url":"http://reports.example.com/","expect":"deny","reason":"service_not_in_session"}"#,
    );
    let report = run_cases(&example(), input.as_bytes()).expect("case");
    assert_eq!(report.passed, 1);
    assert!(report.uncovered.contains("agents/example-reports"));
}

#[test]
fn maximum_rate_history_is_seeded_in_one_batch_per_case() {
    let config = TrustConfig::parse(br#"{"vaults":[{"name":"agents","services":[{
        "name":"up","host":"example.com","scheme":"https","permission":"always",
        "credential":{"header":"authorization","value_file":"tok"},
        "rules":[{"name":"limit","path":"*","action":"rate_limit","max_requests":1000000,"window_secs":60}]
    }]}]}"#).expect("rate config");
    let case = r#"{"method":"GET","url":"http://example.com/","sent_before":1000000,"expect":"rate_limited"}"#;
    let cases = one_case(&vec![case; MAX_CASES].join(","));
    let start = std::time::Instant::now();
    let report = run_cases(&config, cases.as_bytes()).expect("maximum suite");
    assert_eq!(report.passed, MAX_CASES);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn approval_skips_holds_but_not_block_never_or_spent_limits() {
    let cases = one_case(
        r#"
        {"method":"POST","url":"http://api.example.com/v1/items","approved":true,"expect":"allow"},
        {"method":"GET","url":"http://api.example.com/admin/users","approved":true,"expect":"deny","reason":"block_rule"},
        {"method":"POST","url":"http://api.example.com/v1/items","approved":true,"sent_before":30,"expect":"rate_limited"},
        {"method":"GET","url":"http://api.example.com/v1/items","approved":true,"expect":"deny","reason":"grant_never",
         "session":{"vault":"agents","grants":[{"service":"example-api","permission":"never"}]}}
    "#,
    );
    let report = run_cases(&example(), cases.as_bytes()).expect("approved cases");
    assert_eq!(report.passed, 4, "{report:?}");
    assert!(report.cases.iter().all(|case| case.approved));
}

#[test]
fn an_empty_vault_cannot_supply_a_session() {
    let config = TrustConfig::parse(br#"{"vaults":[{"name":"agents","services":[]}]}"#)
        .expect("empty vault");
    let cases = br#"{"cases":[{"session":{"vault":"agents"},"method":"GET","url":"http://example.com/","expect":"deny"}]}"#;
    let err = run_cases(&config, cases).expect_err("no services");
    assert!(
        err.contains("cases[0].session.services: list at least one service"),
        "{err}"
    );
}

#[test]
fn a_session_shape_error_identifies_the_case() {
    let config = example();
    let raw = parse_cases(CASES).expect("cases");
    let (mut sessions, cases) = preflight::prepare(&config, &raw).expect("plan");
    let session = &mut sessions[cases[0].session];
    session.started_by.clear();
    let err = validate_session(&config, session, "cases[0].session").expect_err("incomplete");
    assert!(
        err.starts_with("cases[0].session:") && err.contains("incomplete"),
        "{err}"
    );
}

#[test]
fn the_file_session_lists_every_service_and_a_case_session_replaces_it() {
    let json = r#"{"session":{"vault":"agents","grants":[{"service":"example-api","tool":"write","permission":"always"}]},
        "cases":[
          {"method":"POST","url":"http://api.example.com/v1/items","expect":"allow","reason":"grant"},
          {"method":"GET","url":"http://reports.example.com/","expect":"approval"},
          {"session":{"vault":"agents","services":["example-reports"]},
           "method":"POST","url":"http://api.example.com/v1/items","expect":"deny","reason":"service_not_in_session"},
          {"session":{"vault":"agents"},
           "method":"POST","url":"http://api.example.com/v1/items","expect":"approval","reason":"tool_permission"}
        ]}"#;
    let report = run_cases(&example(), json.as_bytes()).expect("cases");
    let failed: Vec<_> = report.cases.iter().filter(|c| !c.pass).collect();
    assert!(failed.is_empty(), "{failed:#?}");
    assert!(report.cases.iter().all(|c| c.vault == "agents"));
}

#[test]
fn a_case_that_cannot_run_fails_the_file_with_its_location() {
    let call = r#""method":"GET","url":"http://api.example.com/v1/items","expect":"allow""#;
    let cases = [
        (r#"{"cases":[]}"#.to_string(), "list at least one case"),
        (
            format!(r#"{{"cases":[{{{call}}}]}}"#),
            "cases[0].session: required",
        ),
        (
            format!(r#"{{"session":{{"vault":"nope"}},"cases":[{{{call}}}]}}"#),
            "session.vault: the trust config has no vault named \"nope\"",
        ),
        (
            format!(
                r#"{{"session":{{"vault":"agents"}},"cases":[{{{call}}},{{"session":{{"vault":"agents","services":["nope"]}},{call}}}]}}"#
            ),
            "cases[1].session.services: vault agents has no service named \"nope\"",
        ),
        (
            format!(r#"{{"cases":[{{"session":{{"vault":"agents","services":[]}},{call}}}]}}"#),
            "cases[0].session.services: list at least one service",
        ),
        (
            format!(
                r#"{{"session":{{"vault":"agents","services":["example-api","example-api"]}},"cases":[{{{call}}}]}}"#
            ),
            "session.services: a service is listed twice",
        ),
        (
            format!(
                r#"{{"cases":[{{"session":{{"vault":"agents","services":["example-search"],"grants":[{{"service":"example-api","permission":"always"}}]}},{call}}}]}}"#
            ),
            "cases[0].session.grants[0].service: \"example-api\" is not one of this session's services",
        ),
        (
            format!(
                r#"{{"cases":[{{"session":{{"vault":"agents","grants":[{{"service":"example-api","tool":"nope","permission":"always"}}]}},{call}}}]}}"#
            ),
            "cases[0].session.grants[0].tool: service example-api has no tool named \"nope\"",
        ),
        (
            format!(
                r#"{{"cases":[{{"session":{{"vault":"agents","grants":[{{"service":"example-api","permission":"always"}},{{"service":"example-api","permission":"never"}}]}},{call}}}]}}"#
            ),
            "cases[0].session.grants[1]: a second grant",
        ),
        (
            one_case(r#"{"method":"TRACE","url":"http://api.example.com/","expect":"deny"}"#),
            "cases[0].method:",
        ),
        (
            one_case(r#"{"method":"GET","url":"https://api.example.com/v1","expect":"allow"}"#),
            "cases[0].url: send http://",
        ),
        (
            one_case(
                r#"{"method":"GET","url":"http://api.example.com/v1/../admin","expect":"deny"}"#,
            ),
            "cases[0].url: path is not accepted",
        ),
        (
            one_case(r#"{"method":"GET","url":"http://api.example.com/%2fadmin","expect":"deny"}"#),
            "cases[0].url: path is not accepted",
        ),
        (
            one_case(r#"{"method":"GET","url":"http://user:pw@api.example.com/","expect":"deny"}"#),
            "cases[0].url: userinfo",
        ),
        (
            one_case(r#"{"method":"GET","url":"/v1/items","expect":"allow"}"#),
            "cases[0].url:",
        ),
        (
            one_case(&format!(r#"{{{call},"reason":""}}"#)),
            "cases[0].reason:",
        ),
        (
            one_case(&format!(r#"{{{call},"reason":"Never"}}"#)),
            "cases[0].reason:",
        ),
        (
            one_case(&format!(r#"{{{call},"reason":"{}"}}"#, "a".repeat(65))),
            "cases[0].reason:",
        ),
        (
            one_case(&format!(r#"{{{call},"rule":"-invalid"}}"#)),
            "cases[0].rule:",
        ),
        (
            one_case(&format!(r#"{{{call},"rule":"no\u202e-admin"}}"#)),
            "cases[0].rule:",
        ),
        (
            one_case(&format!(r#"{{{call},"sent_before":1000001}}"#)),
            "cases[0].sent_before: must be at most 1000000",
        ),
        (
            one_case(r#"{"method":"GET","url":"http://api.example.com/v1/items","expect":"hold"}"#),
            "unknown variant `hold`",
        ),
        (
            one_case(&format!(r#"{{{call},"step":8}}"#)),
            "unknown field `step`",
        ),
        (
            format!(r#"{{"session":{{"vault":"agents","token":"x"}},"cases":[{{{call}}}]}}"#),
            "unknown field `token`",
        ),
        ("not json".to_string(), "cases file:"),
    ];
    for (json, want) in cases {
        let err = run_cases(&example(), json.as_bytes()).expect_err(&json);
        assert!(err.contains(want), "{json}\n  want {want}\n  got {err}");
    }
    let mut big = one_case(&format!("{{{call}}}")).into_bytes();
    big.resize(MAX_CASES_FILE + 1, b' ');
    let err = run_cases(&example(), &big).expect_err("too large");
    assert!(err.contains("larger than 1 MiB"), "{err}");
}

#[test]
fn the_summary_lists_credential_names_and_what_startup_needs() {
    let summary = summarize(&example());
    assert_eq!(summary.vaults.len(), 1);
    let api = &summary.vaults[0].services[0];
    assert_eq!(
        (api.name.as_str(), api.tools, api.rules),
        ("example-api", 2, 2)
    );
    assert_eq!(
        api.credential,
        CredentialName {
            source: "file",
            name: "example-api.token".into()
        }
    );
    assert_eq!(
        summary.credential_files,
        vec!["example-api.token", "example-reports.password"]
    );
    assert_eq!(
        summary.secrets,
        vec![
            "EXAMPLE_BOT_TOKEN",
            "EXAMPLE_DEPLOY_KEY",
            "EXAMPLE_GIT_TOKEN",
            "EXAMPLE_MAIL_CLIENT_SECRET",
            "EXAMPLE_SEARCH_KEY"
        ]
    );
    let mail = &summary.vaults[0].services[5];
    assert_eq!(
        mail.credential,
        CredentialName {
            source: "oauth",
            name: "example-mail".into()
        }
    );
}

#[test]
fn a_report_names_no_credential_and_no_session_token() {
    let report = run_cases(&example(), CASES).expect("example cases");
    let text = serde_json::to_string(&report).expect("encode");
    for needle in [
        "example-api.token",
        "example-reports.password",
        "EXAMPLE_SEARCH_KEY",
        "EXAMPLE_BOT_TOKEN",
        "EXAMPLE_GIT_TOKEN",
        "private-token",
        "value_file",
        "secret",
        "placement",
        "api_key",
        "{value}",
        "prefix",
        "Bearer",
        "authorization",
        "token_hash",
        &"0".repeat(32),
    ] {
        assert!(!text.contains(needle), "{needle} in {text}");
    }
}

/// A case and the check route of a running console, for the same session,
/// give the same answer: one policy, not a copy of it.
#[test]
fn each_case_matches_the_check_route_of_a_running_console() {
    let config = r#"{"vaults":[{"name":"lab","services":[
        {"name":"up","host":"api.example.com","scheme":"https",
         "credential":{"header":"authorization","prefix":"Bearer ","value_file":"up.token"},
         "permission":"approval",
         "tools":[
           {"name":"read","methods":["GET","HEAD"],"path":"/v1/*","permission":"always"},
           {"name":"write","methods":["POST","DELETE"],"path":"/v1/*","permission":"approval"}
         ],
         "rules":[
           {"name":"no-admin","path":"/admin/*","action":"block"},
           {"name":"hold-export","methods":["GET"],"path":"/v1/export","action":"approval"},
           {"name":"health","methods":["GET"],"path":"/health","action":"allow"}
         ]},
        {"name":"other","host":"other.example.com","scheme":"https",
         "credential":{"header":"x-api-key","value_file":"up.token"},"permission":"always"}
    ]}]}"#;
    let calls = [
        ("GET", "/v1/items"),
        ("POST", "/v1/items"),
        ("DELETE", "/v1/items"),
        ("GET", "/v1/export"),
        ("GET", "/health"),
        ("GET", "/admin/root"),
        ("PUT", "/v1/items"),
        ("GET", "/elsewhere"),
    ];
    let state = temp_dir("policy-cases-state");
    let creds = temp_dir("policy-cases-creds");
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(creds.join("up.token"))
            .expect("credential");
        writeln!(file, "credential-value-canary").expect("write");
    }
    let parsed = TrustConfig::parse(config.as_bytes()).expect("config");
    let console = Console::open(
        parsed.clone(),
        &state,
        &creds,
        OpenOpts::new("https://boopie.example.com", "127.0.0.1:9"),
    )
    .expect("console");
    let id = console
        .create_session("agent", "a@example.com", "lab", &["up".into()], 2)
        .expect("session");
    let token = console.take_reveal(&id, "a@example.com").expect("token");
    for grants in [
        Vec::new(),
        vec![("write", Permission::Always)],
        vec![("read", Permission::Never)],
    ] {
        for (tool, permission) in &grants {
            console
                .grant(
                    &id,
                    "a@example.com",
                    "up",
                    Some((*tool).into()),
                    *permission,
                )
                .expect("grant");
        }
        let grant_json: Vec<String> = grants
            .iter()
            .map(|(tool, permission)| {
                format!(
                    r#"{{"service":"up","tool":"{tool}","permission":"{}"}}"#,
                    crate::agent_cli::permission_text(*permission)
                )
            })
            .collect();
        let cases: Vec<String> = calls
            .iter()
            .map(|(method, path)| {
                format!(
                    r#"{{"method":"{method}","url":"http://api.example.com{path}","expect":"allow"}}"#
                )
            })
            .chain(std::iter::once(
                r#"{"method":"GET","url":"http://other.example.com/","expect":"deny"}"#.to_string(),
            ))
            .collect();
        let json = format!(
            r#"{{"session":{{"vault":"lab","services":["up"],"grants":[{}]}},"cases":[{}]}}"#,
            grant_json.join(","),
            cases.join(",")
        );
        let report = run_cases(&parsed, json.as_bytes()).expect("cases");
        for case in &report.cases {
            let live = console
                .check_call(
                    &token,
                    CHECK_ROUTE,
                    &case.got.method,
                    &case.got.host,
                    &case.got.path,
                )
                .unwrap_or_else(|_| panic!("check {}", case.url));
            assert_eq!(case.got, live, "{grants:?} {}", case.url);
        }
        for (tool, _) in &grants {
            console
                .revoke_grant(&id, "a@example.com", "up", Some(*tool))
                .expect("revoke");
        }
    }
}
