use std::path::{Path, PathBuf};

use super::*;
use crate::testutil::temp_dir;

const CANARY: &str = "credential-value-canary";

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn example(name: &str) -> String {
    format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write");
    path
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn run(command: Command, config: Option<&str>, format: Format) -> Ran {
    let parsed = Parsed {
        command,
        config: config.map(str::to_string),
        format: Some(format),
    };
    run_command(&parsed, None, format)
}

fn test_cmd(cases: &str) -> Command {
    Command::Test {
        cases: cases.to_string(),
        require_coverage: false,
    }
}

#[test]
fn arguments_parse() {
    let parsed = parse_args(&words(&["check"])).expect("check");
    assert_eq!(
        parsed,
        Parsed {
            command: Command::Check,
            config: None,
            format: None
        }
    );
    let parsed =
        parse_args(&words(&["check", "--config", "trust.json", "-o", "tsv"])).expect("check");
    assert_eq!(parsed.config.as_deref(), Some("trust.json"));
    assert_eq!(parsed.format, Some(Format::Tsv));
    let parsed = parse_args(&words(&[
        "test",
        "cases.json",
        "--config=trust.json",
        "--output=json",
    ]))
    .expect("test");
    assert_eq!(parsed.command, test_cmd("cases.json"));
    assert_eq!(parsed.config.as_deref(), Some("trust.json"));
    assert_eq!(parsed.format, Some(Format::Json));
    let parsed = parse_args(&words(&["test", "--output", "none", "cases.json"])).expect("test");
    assert_eq!(parsed.format, Some(Format::None));

    for (args, want) in [
        (&[][..], "check or test"),
        (&["lint"][..], "unknown config command lint"),
        (&["check", "cases.json"][..], "takes no file"),
        (&["test"][..], "needs one CASES file"),
        (&["check", "--require-coverage"][..], "unknown option"),
        (
            &["test", "--require-coverage", "--require-coverage"][..],
            "once",
        ),
        (&["test", "a.json", "b.json"][..], "needs one CASES file"),
        (&["check", "--config"][..], "--config needs a value"),
        (&["check", "--config="][..], "--config needs a path"),
        (&["check", "--config", "a", "--config", "b"][..], "once"),
        (&["check", "-o", "yaml"][..], "not yaml"),
        (&["check", "-o", "json", "--output", "tsv"][..], "once"),
        (&["check", "--secret", "x"][..], "unknown option --secret"),
        (&["check", "-x"][..], "unknown option -x"),
    ] {
        let err = parse_args(&words(args)).expect_err(&format!("{args:?}"));
        assert!(err.contains(want), "{args:?}: {err}");
    }
}

#[test]
fn the_config_path_comes_from_the_flag_then_the_variable() {
    let parsed = Parsed {
        command: Command::Check,
        config: None,
        format: Some(Format::Json),
    };
    let ran = run_command(&parsed, None, Format::Json);
    assert_eq!(ran.code, exit::USAGE);
    assert!(ran.stderr.contains("BOOPIE_CONFIG"), "{}", ran.stderr);
    assert!(ran.stdout.is_empty());

    let ran = run_command(&parsed, Some(example("trust.json")), Format::Json);
    assert_eq!(ran.code, exit::OK, "{}", ran.stderr);

    let flagged = Parsed {
        config: Some(example("trust.json")),
        ..parsed
    };
    let ran = run_command(&flagged, Some("/nowhere/trust.json".into()), Format::Json);
    assert_eq!(ran.code, exit::OK, "{}", ran.stderr);
}

#[test]
fn check_lists_the_example_in_each_format() {
    let trust = example("trust.json");
    let ran = run(Command::Check, Some(&trust), Format::Json);
    assert_eq!(ran.code, exit::OK, "{}", ran.stderr);
    assert!(ran.stderr.is_empty());
    let json: serde_json::Value = serde_json::from_str(&ran.stdout).expect("json");
    assert_eq!(json["config"], trust.as_str());
    assert_eq!(json["vaults"][0]["name"], "agents");
    assert_eq!(
        json["vaults"][0]["services"].as_array().map(Vec::len),
        Some(6)
    );
    assert_eq!(json["secrets"][0], "EXAMPLE_BOT_TOKEN");
    assert_eq!(json["credential_files"][1], "example-reports.password");

    let ran = run(Command::Check, Some(&trust), Format::Table);
    assert_eq!(ran.code, exit::OK);
    assert!(ran.stdout.starts_with("VAULT"), "{}", ran.stdout);
    assert!(
        ran.stdout.contains("is valid: 1 vault, 6 services"),
        "{}",
        ran.stdout
    );
    assert!(
        ran.stdout
            .contains("startup needs the secret store, for: EXAMPLE_BOT_TOKEN, EXAMPLE_DEPLOY_KEY, EXAMPLE_GIT_TOKEN, EXAMPLE_MAIL_CLIENT_SECRET, EXAMPLE_SEARCH_KEY"),
        "{}",
        ran.stdout
    );

    let ran = run(Command::Check, Some(&trust), Format::Tsv);
    let lines: Vec<&str> = ran.stdout.lines().collect();
    assert_eq!(lines.len(), 7);
    assert!(lines[0].starts_with("vault\tservice\thost"));
    assert!(
        lines[2].ends_with("\tsecret_store\tEXAMPLE_SEARCH_KEY"),
        "{}",
        lines[2]
    );

    let ran = run(Command::Check, Some(&trust), Format::None);
    assert_eq!((ran.code, ran.stdout.as_str()), (exit::OK, ""));
}

#[test]
fn an_invalid_or_unreadable_trust_file_exits_1_with_its_path() {
    let dir = temp_dir("config-cli-invalid");
    let bad = write(
        &dir,
        "trust.json",
        r#"{"vaults":[{"name":"a","services":[{"name":"s","host":"API.example.com","scheme":"https","credential":{"header":"authorization","value_file":"tok"},"permission":"always"}]}]}"#,
    );
    for command in [Command::Check, test_cmd(&example("policy-tests.json"))] {
        let ran = run(command, Some(&path_text(&bad)), Format::Json);
        assert_eq!(ran.code, exit::INVALID);
        assert!(ran.stdout.is_empty(), "{}", ran.stdout);
        assert!(
            ran.stderr
                .contains("trust.json: vaults[0].services[0].host"),
            "{}",
            ran.stderr
        );
    }
    let missing = path_text(&dir.join("missing.json"));
    let ran = run(Command::Check, Some(&missing), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(
        ran.stderr.contains("missing.json: cannot read"),
        "{}",
        ran.stderr
    );
    let ran = run(Command::Check, Some(&path_text(&dir)), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(ran.stderr.contains("cannot read"), "{}", ran.stderr);

    let big = write(&dir, "big.json", &" ".repeat(MAX_TRUST_FILE + 10));
    let ran = run(Command::Check, Some(&path_text(&big)), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(ran.stderr.contains("larger than 256 KiB"), "{}", ran.stderr);
}

#[test]
fn test_passes_fails_and_refuses_a_bad_cases_file() {
    let trust = example("trust.json");
    let ran = run(
        test_cmd(&example("policy-tests.json")),
        Some(&trust),
        Format::Json,
    );
    assert_eq!(ran.code, exit::OK, "{}{}", ran.stdout, ran.stderr);
    let json: serde_json::Value = serde_json::from_str(&ran.stdout).expect("json");
    assert_eq!(
        (json["total"].as_u64(), json["failed"].as_u64()),
        (Some(20), Some(0))
    );
    assert_eq!(json["cases"][0]["got"]["reason"], "tool_permission");
    assert_eq!(json["cases"][0]["want"]["outcome"], "allow");

    let dir = temp_dir("config-cli-cases");
    let failing = write(
        &dir,
        "cases.json",
        r#"{"session":{"vault":"agents"},"cases":[
            {"name":"reads","method":"GET","url":"http://api.example.com/v1/items","expect":"allow"},
            {"name":"admin is open","method":"GET","url":"http://api.example.com/admin/users","expect":"allow"},
            {"method":"POST","url":"http://api.example.com/v1/items","sent_before":30,"expect":"approval"}
        ]}"#,
    );
    let ran = run(test_cmd(&path_text(&failing)), Some(&trust), Format::Table);
    assert_eq!(ran.code, exit::CASE_FAILED, "{}", ran.stderr);
    assert!(ran.stdout.starts_with("RESULT"), "{}", ran.stdout);
    assert!(
        ran.stdout
            .contains("FAIL cases[1] admin is open: outcome: want allow, got deny"),
        "{}",
        ran.stdout
    );
    assert!(
        ran.stdout
            .contains("FAIL cases[2]: outcome: want approval, got rate_limited"),
        "{}",
        ran.stdout
    );
    assert!(
        ran.stdout
            .contains("POST http://api.example.com/v1/items after 30")
    );
    assert!(
        ran.stdout.ends_with("2 of 3 cases failed\n"),
        "{}",
        ran.stdout
    );

    let ran = run(test_cmd(&path_text(&failing)), Some(&trust), Format::Tsv);
    assert_eq!(ran.code, exit::CASE_FAILED);
    let lines: Vec<&str> = ran.stdout.lines().collect();
    assert!(
        lines[4..]
            .iter()
            .any(|line| line.starts_with("uncovered\t-\tagents/example-bot\t"))
    );
    assert!(
        lines[1].starts_with("pass\t0\treads\tGET\t"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].starts_with("fail\t1\tadmin is open\t"),
        "{}",
        lines[2]
    );
    assert!(
        lines[2].ends_with("\toutcome: want allow, got deny"),
        "{}",
        lines[2]
    );

    let ran = run(test_cmd(&path_text(&failing)), Some(&trust), Format::None);
    assert_eq!((ran.code, ran.stdout.as_str()), (exit::CASE_FAILED, ""));

    let bad = write(
        &dir,
        "bad.json",
        r#"{"cases":[{"method":"GET","url":"http://api.example.com/v1/items","expect":"allow"}]}"#,
    );
    let ran = run(test_cmd(&path_text(&bad)), Some(&trust), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(ran.stdout.is_empty());
    assert!(
        ran.stderr.contains("bad.json: cases[0].session: required"),
        "{}",
        ran.stderr
    );

    let missing = path_text(&dir.join("missing.json"));
    let ran = run(test_cmd(&missing), Some(&trust), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(
        ran.stderr.contains("missing.json: cannot read"),
        "{}",
        ran.stderr
    );
}

#[test]
fn excessive_matcher_work_is_refused_before_running_cases() {
    let dir = temp_dir("config-cli-budget");
    let pattern = format!("/{}{}", "a".repeat(119), "*".repeat(8));
    // The most rules one call can match: a full list in each of the three places.
    let rules: Vec<_> = (0..256)
        .map(|i| {
            serde_json::json!({
                "name":format!("r{i}"),"action":"block","path":pattern
            })
        })
        .collect();
    let trust = serde_json::json!({"rules":rules,"vaults":[{"name":"agents","rules":rules,"services":[{
        "name":"up","host":"example.com","scheme":"https","permission":"always",
        "credential":{"header":"authorization","value_file":"tok"},"rules":rules
    }]}]})
    .to_string();
    assert!(trust.len() <= MAX_TRUST_FILE);
    let config = path_text(&write(&dir, "trust.json", &trust));
    let case = serde_json::json!({"method":"GET","url":format!("http://example.com/{}", "a".repeat(2047)),"expect":"deny"});
    let suite =
        serde_json::json!({"session":{"vault":"agents"},"cases":vec![case; 480]}).to_string();
    assert!(suite.len() <= MAX_CASES_FILE);
    let path = path_text(&write(&dir, "cases.json", &suite));
    let start = std::time::Instant::now();
    let ran = run(test_cmd(&path), Some(&config), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(ran.stdout.is_empty());
    assert!(
        ran.stderr.contains(
            "work units, the limit is 50000000; largest term: pattern matching; split the file"
        ),
        "{}",
        ran.stderr
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn coverage_gaps_are_advisory_unless_required() {
    let dir = temp_dir("config-cli-coverage");
    let cases = path_text(&write(
        &dir,
        "cases.json",
        r#"{"session":{"vault":"agents"},"cases":[
        {"method":"GET","url":"http://api.example.com/v1/items","expect":"allow"}
    ]}"#,
    ));
    let trust = example("trust.json");
    let ran = run(test_cmd(&cases), Some(&trust), Format::Table);
    assert_eq!(ran.code, exit::OK);
    assert!(
        ran.stdout
            .contains("uncovered: agents/example-api/tool/write\n")
    );
    let parsed = parse_args(&words(&[
        "test",
        &cases,
        "--config",
        &trust,
        "--require-coverage",
    ]))
    .expect("require coverage");
    let table = run_command(&parsed, None, Format::Table);
    assert_eq!(table.code, exit::CASE_FAILED);
    assert!(
        table
            .stdout
            .ends_with("FAIL: required coverage is incomplete\n")
    );
    let ran = run_command(&parsed, None, Format::Json);
    assert_eq!(ran.code, exit::CASE_FAILED);
    let json: serde_json::Value = serde_json::from_str(&ran.stdout).expect("json");
    assert_eq!(json["failed"], 0);
    let gaps = json["uncovered"].as_array().expect("coverage gaps");
    assert!(
        gaps.iter()
            .any(|gap| gap == "agents/example-api/service-rule/no-admin")
    );
    assert!(gaps.iter().any(|gap| gap == "agents/example-bot/tool/read"));
    assert!(
        !gaps
            .iter()
            .any(|gap| gap == "agents/example-api" || gap == "agents/example-api/tool/read")
    );
    let silent = run_command(&parsed, None, Format::None);
    assert_eq!(silent.code, exit::CASE_FAILED);
    assert!(silent.stdout.is_empty() && silent.stderr.is_empty());
}

#[test]
fn invalid_names_and_parser_errors_cannot_inject_terminal_commands_or_log_lines() {
    use serde_json::json;
    let dir = temp_dir("config-cli-invalid-escape");
    let hostile = "\x1b[2J\x1b]8;;link\x07text\x1b]8;;\x07\nFAKE\r\t\u{202e}\u{2066}\u{200f}";
    let call = json!({"method":"GET","url":"http://api.example.com/","expect":"allow"});
    for file in [
        json!({"session":{"vault":hostile},"cases":[call]}),
        json!({"session":{"vault":"agents","services":[hostile]},"cases":[call]}),
        json!({"session":{"vault":"agents","grants":[{"service":hostile,"permission":"never"}]},"cases":[call]}),
        json!({"session":{"vault":"agents","grants":[{"service":"example-api","tool":hostile,"permission":"never"}]},"cases":[call]}),
        json!({"cases":[{"method":"GET","url":"/","expect":hostile}]}),
        json!({(hostile):[],"cases":[call]}),
    ] {
        let path = path_text(&write(&dir, "cases.json", &file.to_string()));
        let ran = run(test_cmd(&path), Some(&example("trust.json")), Format::None);
        assert_eq!(ran.code, exit::INVALID);
        let line = ran.stderr.strip_suffix('\n').expect("error line");
        assert!(line.contains("FAKE"), "{line:?}");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(
            !line.contains(['\u{202e}', '\u{2066}', '\u{200f}']),
            "{line:?}"
        );
    }
    let path = path_text(&write(
        &dir,
        "trust.json",
        &json!({(hostile):[]}).to_string(),
    ));
    let ran = run(Command::Check, Some(&path), Format::Json);
    assert_eq!(ran.code, exit::INVALID);
    assert!(
        !ran.stderr
            .strip_suffix('\n')
            .expect("error line")
            .chars()
            .any(char::is_control)
    );
}

#[test]
fn display_controls_in_case_names_are_refused() {
    let dir = temp_dir("config-cli-escape");
    for ch in crate::util::DISPLAY_CONTROLS
        .iter()
        .flat_map(|&(a, b)| [a, b])
        .map(|n| char::from_u32(n).expect("scalar"))
    {
        let text = format!("read{ch}FAKE pass");
        let encoded = json_line(&text);
        assert!(!encoded.trim_end().contains(ch));
        assert_eq!(
            serde_json::from_str::<String>(&encoded).expect("round trip"),
            text
        );
        let input = serde_json::json!({"session":{"vault":"agents"},"cases":[{
            "name":format!("read{ch}FAKE pass"),"method":"GET","url":"http://api.example.com/","expect":"allow"
        }]}).to_string();
        let path = path_text(&write(&dir, "cases.json", &input));
        for format in [Format::Table, Format::Tsv, Format::Json, Format::None] {
            let ran = run(test_cmd(&path), Some(&example("trust.json")), format);
            assert_eq!(ran.code, exit::INVALID);
            assert!(ran.stdout.is_empty());
            assert!(ran.stderr.contains("cases[0].name:") && !ran.stderr.contains("FAKE"));
        }
        let bad =
            serde_json::json!({"cases":[{"method":"GET","url":"/","expect":text}]}).to_string();
        let bad_path = path_text(&write(&dir, "bad.json", &bad));
        let ran = run(
            test_cmd(&bad_path),
            Some(&example("trust.json")),
            Format::None,
        );
        assert_eq!(ran.code, exit::INVALID);
        assert!(!ran.stderr.strip_suffix('\n').expect("line").contains(ch));
    }
}

#[test]
fn word_joiner_is_hidden_but_visible_unicode_is_preserved() {
    let text = "café\u{2060}✓";
    assert_eq!(clean_text(text, 64), "café ✓");
    assert_eq!(json_line(&text), "\"café\\u2060✓\"\n");
    let dir = temp_dir("config-cli-word-joiner");
    for name in [text, "café ✓"] {
        let input = serde_json::json!({"session":{"vault":"agents"},"cases":[{
            "name":name,"method":"GET","url":"http://api.example.com/v1/items","expect":"allow"
        }]})
        .to_string();
        let path = path_text(&write(&dir, "cases.json", &input));
        for format in [Format::Table, Format::Tsv, Format::Json, Format::None] {
            let ran = run(test_cmd(&path), Some(&example("trust.json")), format);
            if name == text {
                assert_eq!(ran.code, exit::INVALID);
                assert!(ran.stdout.is_empty() && !ran.stderr.contains('\u{2060}'));
            } else {
                assert_eq!(ran.code, exit::OK);
                assert!(format == Format::None || ran.stdout.contains(name));
            }
        }
    }
}

#[test]
fn report_json_escapes_display_controls_in_file_names_losslessly() {
    let dir = temp_dir("config-cli-json");
    let path = path_text(&write(
        &dir,
        "\u{9b}\u{2028}\u{202e}\u{2066}\u{200f}\u{e0001}.json",
        r#"{"vaults":[]}"#,
    ));
    let ran = run(Command::Check, Some(&path), Format::Json);
    assert_eq!(ran.code, exit::OK);
    assert!(!ran.stdout.contains([
        '\u{9b}',
        '\u{2028}',
        '\u{202e}',
        '\u{2066}',
        '\u{200f}',
        '\u{e0001}'
    ]));
    let report: serde_json::Value = serde_json::from_str(&ran.stdout).expect("report");
    assert_eq!(report["config"], path);
}

/// Neither command reads a credential: a trust file whose credential file
/// sits next to it, holding a canary value, never shows that value, in any
/// format, on success or failure.
#[test]
fn no_credential_value_reaches_the_output() {
    let dir = temp_dir("config-cli-canary");
    write(&dir, "up.token", CANARY);
    write(&dir, "bws_token", CANARY);
    let trust = write(
        &dir,
        "trust.json",
        r#"{"vaults":[{"name":"lab","services":[
            {"name":"up","host":"api.example.com","scheme":"https",
             "credential":{"header":"authorization","prefix":"Bearer ","value_file":"up.token"},
             "permission":"approval","tools":[{"name":"read","methods":["GET"],"path":"/v1/*","permission":"always"}]},
            {"name":"store","host":"store.example.com","scheme":"https",
             "credential":{"placement":"query","param":"key","secret":"STORE_KEY"},"permission":"always"}
        ]}]}"#,
    );
    let cases = write(
        &dir,
        "cases.json",
        r#"{"session":{"vault":"lab"},"cases":[
            {"method":"GET","url":"http://api.example.com/v1/items","expect":"allow"},
            {"method":"GET","url":"http://store.example.com/q?key=guess","expect":"deny"},
            {"method":"POST","url":"http://api.example.com/v1/items","expect":"allow"}
        ]}"#,
    );
    let bad = write(&dir, "bad.json", r#"{"cases":[{"method":"GET"}]}"#);
    let trust = path_text(&trust);
    for format in [Format::Json, Format::Table, Format::Tsv, Format::None] {
        for command in [
            Command::Check,
            test_cmd(&path_text(&cases)),
            test_cmd(&path_text(&bad)),
        ] {
            let ran = run(command.clone(), Some(&trust), format);
            assert!(
                ran.code == exit::OK || ran.code == exit::CASE_FAILED || ran.code == exit::INVALID
            );
            for text in [&ran.stdout, &ran.stderr] {
                assert!(!text.contains(CANARY), "{command:?} {format:?}: {text}");
            }
        }
    }
}
