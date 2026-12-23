//! Console operations: approval windows, approve and remember, trust config
//! reload, the approval page's new forms, and the operator socket.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use boopie_console_server::server::body::{BoxBody, RequestBody};
use bytes::Bytes;
use http::{Request as HttpRequest, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use serde_json::Value;
use tower::ServiceExt;

mod break_glass;
mod elevation;
mod grants;
mod scheduling;
mod session_templates;
mod issuance;
mod voters;
mod kill_switch;

use super::*;
use crate::admin_api::{self, ErrorKind, Request};
use crate::agent_api::Outcome;
use crate::gate::APPROVER_HEADER;
use crate::testutil::{temp_dir, write_private};

const ORIGIN: &str = "https://boopie.example.com";
const EMAIL: &str = "a@example.com";
const HOST: &str = "api.example.com";
const OTHER: &str = "other.example.com";

/// `up` has two tools that both need approval, and an approval rule on
/// part of `write`. `other` has no tools.
const FULL: &str = r#"{"vaults":[{"name":"lab","services":[
  {"name":"up","host":"api.example.com","scheme":"https",
   "credential":{"header":"authorization","value_file":"up.token"},"permission":"approval",
   "tools":[{"name":"read","methods":["GET"],"path":"/v1/*","permission":"approval"},
            {"name":"write","methods":["POST"],"path":"/v1/*","permission":"approval"}],
   "rules":[{"name":"danger","methods":["POST"],"path":"/v1/danger*","action":"approval"}]},
  {"name":"other","host":"other.example.com","scheme":"https",
   "credential":{"header":"authorization","value_file":"other.token"},"permission":"approval"}
]}]}"#;

/// `other` is gone, and `up` lost its `write` tool.
const REDUCED: &str = r#"{"vaults":[{"name":"lab","services":[
  {"name":"up","host":"api.example.com","scheme":"https",
   "credential":{"header":"authorization","value_file":"up.token"},"permission":"approval",
   "tools":[{"name":"read","methods":["GET"],"path":"/v1/*","permission":"approval"}]}
]}]}"#;

struct Fix {
    console: Arc<Console>,
    state: PathBuf,
    creds: PathBuf,
    config_path: PathBuf,
    id: String,
    token: String,
}

fn fixture(json: &str) -> Fix {
    let state = temp_dir("boopie-ops-state");
    let creds = temp_dir("boopie-ops-creds");
    write_private(&creds.join("up.token"), b"up-value\n");
    write_private(&creds.join("other.token"), b"other-value\n");
    let config_path = temp_dir("boopie-ops-config").join("trust.json");
    std::fs::write(&config_path, json).expect("config");
    let console = open(&state, &creds, &config_path).expect("console");
    let id = console
        .create_session("agent", EMAIL, "lab", &["up".into(), "other".into()], 2)
        .expect("session");
    let token = console.take_reveal(&id, EMAIL).expect("token");
    Fix {
        console,
        state,
        creds,
        config_path,
        id,
        token,
    }
}

fn open(
    state: &std::path::Path,
    creds: &std::path::Path,
    config_path: &std::path::Path,
) -> Result<Arc<Console>, String> {
    let config = TrustConfig::load(config_path)?;
    let mut opts = OpenOpts::new(ORIGIN, "127.0.0.1:9");
    opts.config_path = Some(config_path.to_path_buf());
    Console::open(config, state, creds, opts)
}

fn start_on(f: &Fix, host: &str, method: &str, path: &str) -> Start {
    f.console
        .start_request(&f.token, method, host, path, "", b"")
}

fn start(f: &Fix, method: &str, path: &str) -> Start {
    start_on(f, HOST, method, path)
}

fn held(start: Start) -> HoldNow {
    match start {
        Start::Hold(hold) => hold,
        Start::Forward(forward) => panic!("forwarded to {}", forward.injection.service),
        Start::Stop(stop) => panic!("stopped: {}", stop.message),
    }
}

fn assert_denied_even_with_approval(f: &Fix, method: &str, host: &str, path: &str) {
    let inner = lock(&f.console.inner);
    let session = inner.sessions.get(&f.id).expect("session");
    let query = policy::Query {
        method,
        host,
        path,
        now: unix_now(),
        approved: true,
        evidence: None,
        standing: false,
    };
    assert!(matches!(
        policy::decide(&inner.config, session, query, None).0,
        Verdict::Deny { .. }
    ));
}

fn forwarded(start: Start) -> ForwardNow {
    match start {
        Start::Forward(forward) => forward,
        Start::Hold(hold) => panic!("held as {}", hold.approval_id),
        Start::Stop(stop) => panic!("stopped: {}", stop.message),
    }
}

fn audit(f: &Fix) -> Vec<Value> {
    std::fs::read_to_string(f.state.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit line"))
        .collect()
}

fn events<'a>(log: &'a [Value], event: &str) -> Vec<&'a Value> {
    log.iter().filter(|line| line["event"] == event).collect()
}

fn read() -> Target {
    Target {
        service: "up".into(),
        tool: Some("read".into()),
    }
}

#[test]
fn only_live_in_scope_canary_attempts_activate_even_when_notifications_are_lost() {
    struct Offline;
    impl Notifier for Offline {
        fn send(&self, _: Push) {}
    }

    let state = temp_dir("canary-state");
    let creds = temp_dir("canary-creds");
    write_private(&creds.join("other.token"), b"other-value\n");
    let parse = |action: &str| {
        let json = FULL.replace(
            r#""credential":{"header":"authorization","value_file":"up.token"}"#,
            &format!(r#""canary":"{action}""#),
        );
        TrustConfig::parse(json.as_bytes()).expect("config")
    };
    let mut opts = OpenOpts::new(ORIGIN, "proxy");
    assert!(Console::open(parse("alert"), &state, &creds, opts).is_err());
    opts = OpenOpts::new(ORIGIN, "proxy");
    opts.notifier = Some(Arc::new(Offline));
    // A callback can re-enter the console to revoke access. A weak reference
    // avoids a cycle; try_lock turns a lock-order regression into a test failure.
    let owner = Arc::new(std::sync::OnceLock::<std::sync::Weak<Console>>::new());
    let target = owner.clone();
    opts.activate = Some(Arc::new(move || {
        let console = target.get().expect("owner").upgrade().expect("live");
        assert!(console.inner.try_lock().is_ok());
        for session in console.sessions().0 {
            console.stop_session(&session.id, "operator").expect("stop");
        }
        Ok(())
    }));
    let console = Console::open(parse("kill"), &state, &creds, opts).expect("console");
    owner.set(Arc::downgrade(&console)).expect("bind");
    let session = |service: &str| {
        console
            .create_session_with_token("agent", EMAIL, "lab", &[service.into()], 2)
            .expect("session")
    };
    let (id, token) = session("up");
    let (_, excluded) = session("other");
    let (ended_id, ended) = session("up");
    console.stop_session(&ended_id, EMAIL).expect("stop");
    let attempt = |token: &str| {
        assert!(matches!(
            console.start_request(token, "POST", HOST, "/v1/danger", "", b"private-body"),
            Start::Stop(_)
        ));
    };
    for invalid in ["invalid", &excluded, &ended] {
        attempt(invalid);
    }
    assert!(console.session(&id).expect("session").open);
    attempt(&token);
    assert!(!console.session(&id).expect("session").open);
    attempt(&token);
    let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
    assert_eq!(audit.matches(r#""event":"canary""#).count(), 1);
    assert!(audit.contains(r#""switch":"paused""#));
    assert!(!audit.contains(token.as_str()) && !audit.contains("private-body"));
}

// ---- windows ---------------------------------------------------------------

#[test]
fn a_window_sends_the_same_calls_until_it_is_revoked_or_runs_out() {
    let f = fixture(FULL);
    let mut first = held(start(&f, "GET", "/v1/a"));
    let view = f.console.approval(&first.approval_id).expect("view");
    assert!(view.standing);
    assert_eq!(view.tool.as_deref(), Some("read"));
    f.console
        .approve(
            &first.approval_id,
            EMAIL,
            ApproveMode::Window { minutes: 15 },
        )
        .expect("approve");
    assert!(matches!(first.rx.try_recv(), Ok(Some(_))));

    // Use: the same session, service and tool goes through without asking.
    let next = forwarded(start(&f, "GET", "/v1/b"));
    assert_eq!(next.injection.service, "up");
    assert!(
        f.console
            .approvals()
            .iter()
            .all(|a| a.state != ApprovalState::Waiting)
    );
    let Ok(report) = f
        .console
        .check_call(&f.token, "/.boopie/v1/check", "GET", HOST, "/v1/c")
    else {
        panic!("check refused");
    };
    assert_eq!(report.outcome, Outcome::Allow);
    assert_eq!(report.reason, "approval_window");

    // Another tool, and another service, still ask.
    let write = held(start(&f, "POST", "/v1/a"));
    f.console.deny(&write.approval_id, EMAIL).expect("deny");
    let other = held(start_on(&f, OTHER, "GET", "/x"));
    f.console.deny(&other.approval_id, EMAIL).expect("deny");

    let windows = f.console.windows();
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].session_id, f.id);
    assert_eq!(windows[0].tool.as_deref(), Some("read"));
    assert_eq!(windows[0].by, EMAIL);

    // Revoke: the next call asks again.
    f.console
        .revoke_window(&f.id, &read(), EMAIL)
        .expect("revoke");
    assert!(f.console.windows().is_empty());
    assert!(f.console.revoke_window(&f.id, &read(), EMAIL).is_err());
    let again = held(start(&f, "GET", "/v1/c"));
    f.console
        .approve(
            &again.approval_id,
            EMAIL,
            ApproveMode::Window { minutes: 1 },
        )
        .expect("approve");
    forwarded(start(&f, "GET", "/v1/d"));

    // Expire: once it runs out it covers nothing, and housekeeping closes it.
    f.console.end_windows_now();
    let late = held(start(&f, "GET", "/v1/e"));
    f.console.housekeeping();
    assert!(f.console.windows().is_empty());
    f.console.deny(&late.approval_id, EMAIL).expect("deny");

    let log = audit(&f);
    assert_eq!(events(&log, "window_open").len(), 2);
    assert_eq!(events(&log, "window_revoke").len(), 1);
    assert_eq!(events(&log, "window_end").len(), 1);
    let under_window: Vec<_> = events(&log, "proxy_forward")
        .into_iter()
        .filter(|line| line.get("window_until").is_some())
        .collect();
    assert_eq!(under_window.len(), 2);
    let approve = events(&log, "approve");
    assert_eq!(approve[0]["mode"], "window");
    assert_eq!(approve[0]["minutes"], 15);
    assert_eq!(approve[0]["tool"], "read");
}

#[test]
fn window_minutes_must_be_1_to_120() {
    let f = fixture(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    for minutes in [0, MAX_WINDOW_MINUTES + 1] {
        let err = f
            .console
            .approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes })
            .expect_err("out of range");
        assert!(err.is_invalid(), "{}", err.message());
    }
    let view = f.console.approval(&hold.approval_id).expect("view");
    assert_eq!(view.state, ApprovalState::Waiting);
    assert!(f.console.windows().is_empty());
}

#[test]
fn ending_a_session_or_dropping_its_service_closes_its_windows() {
    let f = fixture(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes: 5 })
        .expect("approve");
    f.console
        .remove_services(&f.id, EMAIL, &["up".into()])
        .expect("remove");
    assert!(f.console.windows().is_empty());
    f.console
        .add_services(&f.id, EMAIL, &["up".into()])
        .expect("add");
    let hold = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes: 5 })
        .expect("approve");
    f.console
        .grant(&f.id, EMAIL, "up", None, Permission::Approval)
        .expect("grant");
    assert!(
        f.console.windows().is_empty(),
        "a grant closes the windows it touches"
    );
    let hold = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes: 5 })
        .expect("approve");
    f.console.stop_session(&f.id, EMAIL).expect("end");
    assert!(f.console.windows().is_empty());
}

#[test]
fn an_approval_rule_still_asks_inside_a_window() {
    let f = fixture(FULL);
    let hold = held(start(&f, "POST", "/v1/items"));
    f.console
        .approve(
            &hold.approval_id,
            EMAIL,
            ApproveMode::Window { minutes: 15 },
        )
        .expect("approve");
    forwarded(start(&f, "POST", "/v1/more"));
    let danger = held(start(&f, "POST", "/v1/danger-zone"));
    let view = f.console.approval(&danger.approval_id).expect("view");
    assert!(!view.standing);
    for mode in [ApproveMode::Window { minutes: 5 }, ApproveMode::Remember] {
        let err = f
            .console
            .approve(&danger.approval_id, EMAIL, mode)
            .expect_err("only once");
        assert!(
            err.message().contains("only be approved once"),
            "{}",
            err.message()
        );
    }
    f.console
        .approve(&danger.approval_id, EMAIL, ApproveMode::Once)
        .expect("once");
    held(start(&f, "POST", "/v1/danger-again"));
}

#[test]
fn a_call_several_tools_match_maps_to_no_target() {
    let config = TrustConfig::parse(
        br#"{"vaults":[{"name":"lab","services":[{"name":"up","host":"api.example.com","scheme":"https",
        "credential":{"header":"authorization","value_file":"up.token"},"permission":"approval",
        "tools":[{"name":"a","methods":["GET"],"path":"/v1/*","permission":"approval"},
                 {"name":"b","methods":["GET"],"path":"/v1/x*","permission":"approval"}]}]}]}"#,
    )
    .expect("config");
    let session = sessions::Session {
        id: "a".repeat(32),
        token_hash: "b".repeat(64),
        machine_id: None,
        process_bound: false,
        spend: None,
        label: "agent".into(),
        started_by: EMAIL.into(),
        vault: "lab".into(),
        services: vec!["up".into()],
        ssh_keys: Vec::new(),
        grants: Vec::new(),
        ends_unix: u64::MAX,
        stopped: false,
        closed_unix: None,
        created_unix: 1,
    };
    let query = |path| policy::Query {
        method: "GET",
        host: HOST,
        path,
        now: 10,
        approved: false,
        standing: false,
        evidence: None,
    };
    let rates = policy::Rates::default();
    let (_, both) = policy::decide(&config, &session, query("/v1/xy"), Some(&rates));
    assert_eq!(both.tools.len(), 2);
    assert_eq!(policy::hold_target(&config, &session, &both), None);
    let (_, one) = policy::decide(&config, &session, query("/v1/ab"), Some(&rates));
    assert_eq!(
        policy::hold_target(&config, &session, &one),
        Some(Target {
            service: "up".into(),
            tool: Some("a".into())
        })
    );
}

// ---- approve and remember --------------------------------------------------

#[test]
fn approve_and_remember_grants_always_for_that_tool_and_is_audited() {
    let f = fixture(FULL);
    let mut hold = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Remember)
        .expect("remember");
    assert!(matches!(hold.rx.try_recv(), Ok(Some(_))));
    let session = f.console.session(&f.id).expect("session");
    assert_eq!(
        session.grants,
        vec![GrantInfo {
            stale: false,
            service: "up".into(),
            tool: Some("read".into()),
            permission: Permission::Always,
        }]
    );
    assert!(f.console.windows().is_empty());
    forwarded(start(&f, "GET", "/v1/b"));
    // Only that tool: write still asks.
    let write = held(start(&f, "POST", "/v1/a"));
    f.console.deny(&write.approval_id, EMAIL).expect("deny");

    // A service with no tools is remembered whole.
    let other = held(start_on(&f, OTHER, "GET", "/x"));
    f.console
        .approve(&other.approval_id, EMAIL, ApproveMode::Remember)
        .expect("remember");
    forwarded(start_on(&f, OTHER, "POST", "/y"));
    let session = f.console.session(&f.id).expect("session");
    assert!(session.grants.contains(&GrantInfo {
        stale: false,
        service: "other".into(),
        tool: None,
        permission: Permission::Always,
    }));

    let log = audit(&f);
    let grants = events(&log, "grant");
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0]["approval"], hold.approval_id.as_str());
    assert_eq!(grants[0]["tool"], "read");
    assert_eq!(grants[0]["permission"], "always");
    assert_eq!(grants[0]["by"], EMAIL);
    let approve = events(&log, "approve");
    assert_eq!(approve[0]["mode"], "remember");
    // Kept across a restart: it is a session grant.
    drop(f.console);
    let again = open(&f.state, &f.creds, &f.config_path).expect("reopen");
    assert_eq!(again.session(&f.id).expect("session").grants.len(), 2);
}

// ---- reload ----------------------------------------------------------------

fn session_file(f: &Fix) -> Value {
    let bytes = std::fs::read(f.state.join("sessions.json")).expect("read sessions");
    serde_json::from_slice(&bytes).expect("parse sessions")
}

#[test]
fn remembered_access_cannot_survive_a_tighter_config_on_reload_or_startup() {
    for reload_first in [true, false] {
        let mut f = fixture(FULL);
        let hold = held(start(&f, "GET", "/v1/a"));
        f.console
            .approve(&hold.approval_id, EMAIL, ApproveMode::Remember)
            .expect("remember");
        forwarded(start(&f, "GET", "/v1/a"));
        let mut changed: Value = serde_json::from_str(FULL).expect("config");
        changed["vaults"][0]["services"][0]["tools"][0]["permission"] = json!("never");
        std::fs::write(&f.config_path, changed.to_string()).expect("change read");
        let assert_denied = |f: &Fix| {
            assert!(f.console.session(&f.id).expect("session").grants.is_empty());
            let Ok(check) =
                f.console
                    .check_call(&f.token, "/.boopie/v1/check", "GET", HOST, "/v1/a")
            else {
                panic!("check failed")
            };
            assert_eq!((check.step, check.outcome), (8, Outcome::Deny));
            assert!(matches!(
                start(f, "GET", "/v1/a"),
                Start::Stop(Stop { status: 403, .. })
            ));
        };
        if reload_first {
            let report = f.console.reload("test").expect("reload");
            assert_eq!(report.sessions_changed[0].removed_grants, ["up/read"]);
            assert_denied(&f);
        }
        drop(f.console);
        f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
        assert_denied(&f);
        let stored = session_file(&f);
        assert_eq!(stored["sessions"][0]["grants"], json!([]));
        let log = audit(&f);
        let revoked = events(&log, "grant_revoke");
        if reload_first {
            assert!(revoked.is_empty());
        } else {
            assert_eq!(revoked.len(), 1);
            assert_eq!(revoked[0]["by"], "config");
            assert_eq!(revoked[0]["why"], "config_changed");
            assert_eq!(revoked[0]["tool"], "read");
        }
    }
}

#[test]
fn legacy_always_grants_are_removed_and_audited_before_serving() {
    let mut f = fixture(FULL);
    let mut file = session_file(&f);
    file["sessions"][0]["grants"] = json!([
        {"service":"up", "tool":"read", "permission":"always"},
        {"service":"up", "tool":"write", "permission":"always"}
    ]);
    std::fs::write(f.state.join("sessions.json"), file.to_string()).expect("legacy file");
    let mut changed: Value = serde_json::from_str(FULL).expect("config");
    changed["vaults"][0]["services"][0]["tools"][0]["permission"] = json!("never");
    std::fs::write(&f.config_path, changed.to_string()).expect("tighten read");
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("upgrade");
    assert_eq!(session_file(&f)["sessions"][0]["grants"], json!([]));
    assert!(matches!(
        start(&f, "GET", "/v1/a"),
        Start::Stop(Stop { status: 403, .. })
    ));
    held(start(&f, "POST", "/v1/a"));
    let log = audit(&f);
    let dropped = events(&log, "grant_revoke");
    assert_eq!(dropped.len(), 2);
    for (event, tool) in dropped.iter().zip(["read", "write"]) {
        assert_eq!(event["tool"], tool);
        assert_eq!(event["by"], "config");
        assert_eq!(event["why"], "config_changed");
    }
}

#[test]
fn a_stale_whole_service_grant_can_only_tighten_each_tool() {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    let tools = &mut config["vaults"][0]["services"][0]["tools"];
    tools[0]["permission"] = json!("always");
    tools[1]["permission"] = json!("never");
    for reload_first in [true, false] {
        let mut f = fixture(&config.to_string());
        f.console
            .grant(&f.id, EMAIL, "up", None, Permission::Approval)
            .expect("grant");
        let before = session_file(&f);
        let mut changed = config.clone();
        changed["vaults"][0]["services"][0]["tools"][1]["path"] = json!("/admin/*");
        std::fs::write(&f.config_path, changed.to_string()).expect("change path");
        let check = |f: &Fix| {
            held(start(f, "GET", "/v1/a"));
            assert!(matches!(
                start(f, "POST", "/admin/a"),
                Start::Stop(Stop { status: 403, .. })
            ));
            assert_denied_even_with_approval(f, "POST", HOST, "/admin/a");
            assert_eq!(session_file(f), before);
        };
        if reload_first {
            let report = f.console.reload("test").expect("reload");
            assert_eq!(report.sessions_changed[0].limited_grants, ["up"]);
            assert!(report.sessions_changed[0].removed_grants.is_empty());
            check(&f);
            assert!(
                f.console
                    .reload("test")
                    .expect("repeat")
                    .sessions_changed
                    .is_empty()
            );
        }
        drop(f.console);
        f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
        check(&f);
    }
}

#[test]
fn remembering_a_toolless_service_cannot_open_unmatched_paths_after_tools_are_added() {
    let f = fixture(FULL);
    let hold = held(start_on(&f, OTHER, "GET", "/"));
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Remember)
        .expect("remember");
    let mut changed: Value = serde_json::from_str(FULL).expect("config");
    let service = &mut changed["vaults"][0]["services"][1];
    service["permission"] = json!("always");
    service["tools"] = json!([{"name":"read", "path":"/read", "permission":"always"}]);
    std::fs::write(&f.config_path, changed.to_string()).expect("add tools");
    let report = f.console.reload("test").expect("reload");
    assert_eq!(report.sessions_changed[0].removed_grants, ["other"]);
    forwarded(start_on(&f, OTHER, "GET", "/read"));
    assert!(matches!(
        start_on(&f, OTHER, "GET", "/"),
        Start::Stop(Stop { status: 403, .. })
    ));
}

#[test]
fn a_window_is_bound_to_the_definition_not_just_the_name() {
    for (changed, host, path) in [
        (FULL.replace("/v1/", "/v2/"), HOST, "/v2/a"),
        (
            FULL.replace(HOST, "new.example.com"),
            "new.example.com",
            "/v1/a",
        ),
        (FULL.replace("up.token", "other.token"), HOST, "/v1/a"),
    ] {
        let f = fixture(FULL);
        let hold = held(start(&f, "GET", "/v1/a"));
        f.console
            .approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes: 1 })
            .expect("window");
        std::fs::write(&f.config_path, format!("\n{FULL}")).expect("whitespace");
        assert_eq!(
            f.console.reload("test").expect("unchanged").windows_closed,
            0
        );
        forwarded(start(&f, "GET", "/v1/a"));
        std::fs::write(&f.config_path, changed).expect("config");
        assert_eq!(f.console.reload("test").expect("changed").windows_closed, 1);
        assert!(f.console.windows().is_empty());
        assert_eq!(events(&audit(&f), "window_revoke")[0]["why"], "reload");
        held(start_on(&f, host, "GET", path));
    }
}

#[test]
fn a_stale_prompt_can_only_approve_the_original_call_under_current_policy() {
    let f = fixture(FULL);
    let mut hold = held(start(&f, "GET", "/v1/a"));
    std::fs::write(&f.config_path, FULL.replace("/v1/*", "/v1/a*")).expect("change path");
    f.console.reload("test").expect("reload");
    assert!(
        !f.console
            .approval(&hold.approval_id)
            .expect("pending")
            .standing
    );
    for mode in [ApproveMode::Window { minutes: 5 }, ApproveMode::Remember] {
        let err = f
            .console
            .approve(&hold.approval_id, EMAIL, mode)
            .expect_err("stale prompt");
        assert!(err.message().contains("trust config changed"));
    }
    assert!(f.console.windows().is_empty());
    assert!(f.console.session(&f.id).expect("session").grants.is_empty());
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Once)
        .expect("once");
    let proof = hold.rx.try_recv().expect("decision").expect("approved");
    let Ok(permit) = f.console.release_request(&hold.approval_id, proof) else {
        panic!("release failed")
    };
    f.console.set_hours(&f.id, EMAIL, 1).expect("hours");
    assert!(f.console.fence(&permit, "GET", "/v1/a"));
    std::fs::write(&f.config_path, FULL.replace("up.token", "other.token"))
        .expect("change credential");
    f.console.reload("test").expect("reload");
    assert!(!f.console.fence(&permit, "GET", "/v1/a"));
}

#[test]
fn remembering_an_old_prompt_cannot_replace_a_new_denial() {
    let f = fixture(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    f.console
        .grant(&f.id, EMAIL, "up", read().tool, Permission::Never)
        .expect("deny access");
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Remember)
        .expect_err("stale prompt");
    assert!(matches!(
        start(&f, "GET", "/v1/a"),
        Start::Stop(Stop { status: 403, .. })
    ));
}

#[test]
fn the_send_check_respects_grant_revocation_without_charging_the_last_rate_slot_twice() {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["services"][0]["rules"] = json!([{
        "name": "reads", "path": "/v1/*", "action": "rate_limit", "max_requests": 1, "window_secs": 86400
    }]);
    let f = fixture(&config.to_string());
    f.console
        .grant(&f.id, EMAIL, "up", read().tool, Permission::Always)
        .expect("grant");
    let permit = forwarded(start(&f, "GET", "/v1/a"));
    f.console.set_hours(&f.id, EMAIL, 1).expect("hours");
    assert!(f.console.fence(&permit, "GET", "/v1/a"));
    assert!(matches!(
        start(&f, "GET", "/v1/a"),
        Start::Stop(Stop { status: 429, .. })
    ));
    f.console
        .revoke_grant(&f.id, EMAIL, "up", Some("read"))
        .expect("revoke");
    assert!(!f.console.fence(&permit, "GET", "/v1/a"));
}

#[test]
fn concurrent_reloads_read_apply_and_audit_in_sequence() {
    use std::sync::mpsc;
    let f = fixture(FULL);
    let (loaded, wait_loaded) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    *lock(&f.console.after_load) = Some(Box::new(move || {
        loaded.send(()).expect("signal load");
        paused.recv_timeout(Duration::from_secs(5)).expect("resume");
    }));
    std::thread::scope(|scope| {
        let a = scope.spawn(|| f.console.reload("first").expect("first reload"));
        wait_loaded
            .recv_timeout(Duration::from_secs(5))
            .expect("loaded");
        assert!(f.console.reload_lock.try_lock().is_err());
        assert!(f.console.inner.try_lock().is_ok());
        std::fs::write(&f.config_path, REDUCED).expect("new config");
        let (started, wait_started) = mpsc::channel();
        let console = &f.console;
        let b = scope.spawn(move || {
            started.send(()).expect("signal start");
            console.reload("second").expect("second reload")
        });
        wait_started
            .recv_timeout(Duration::from_secs(5))
            .expect("started");
        resume.send(()).expect("resume first");
        assert_eq!(a.join().expect("first").services, 2);
        assert_eq!(b.join().expect("second").services, 1);
    });
    assert_eq!(f.console.vaults()[0].services.len(), 1);
    let log = audit(&f);
    let reloads = events(&log, "config_reload");
    assert_eq!(reloads[0]["by"], "first");
    assert_eq!(reloads[1]["by"], "second");
}

#[test]
fn a_valid_reload_drops_what_is_gone_and_is_audited() {
    let f = fixture(FULL);
    f.console
        .grant(&f.id, EMAIL, "up", Some("read".into()), Permission::Always)
        .expect("grant");
    f.console
        .grant(&f.id, EMAIL, "up", Some("write".into()), Permission::Never)
        .expect("grant");
    f.console
        .grant(&f.id, EMAIL, "other", None, Permission::Approval)
        .expect("grant");
    let hold = held(start_on(&f, OTHER, "GET", "/x"));
    f.console
        .approve(
            &hold.approval_id,
            EMAIL,
            ApproveMode::Window { minutes: 10 },
        )
        .expect("window");

    std::fs::write(&f.config_path, REDUCED).expect("config");
    let report = f.console.reload("test").expect("reload");
    assert_eq!(report.vaults, vec!["lab".to_string()]);
    assert_eq!(report.services, 1);
    assert_eq!(report.windows_closed, 1);
    assert_eq!(
        report.sessions_changed,
        vec![SessionChange {
            id: f.id.clone(),
            label: "agent".into(),
            removed_services: vec!["other".into()],
            removed_grants: vec!["up/read".into(), "other".into()],
            limited_grants: vec!["up/write".into()],
        }]
    );
    let session = f.console.session(&f.id).expect("session");
    assert_eq!(session.services, vec!["up".to_string()]);
    assert_eq!(session.grants.len(), 1);
    assert!(session.grants[0].stale);
    assert_eq!(f.console.vaults()[0].services.len(), 1);
    assert!(f.console.windows().is_empty());
    // The removed write tool's never grant now protects the whole service.
    assert!(matches!(
        start(&f, "GET", "/v1/a"),
        Start::Stop(Stop { status: 403, .. })
    ));
    match start_on(&f, OTHER, "GET", "/x") {
        Start::Stop(stop) => assert_eq!(stop.status, 403),
        _ => panic!("a removed service is still served"),
    }

    let log = audit(&f);
    let reloads = events(&log, "config_reload");
    assert_eq!(reloads.len(), 1);
    assert_eq!(reloads[0]["by"], "test");
    assert_eq!(reloads[0]["sessions_changed"][0]["id"], f.id.as_str());
    let closed = events(&log, "window_revoke");
    assert_eq!(closed.last().expect("closed")["why"], "reload");

    // sessions.json was saved to fit: a restart with the new file loads it.
    drop(f.console);
    let again = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert_eq!(
        again.session(&f.id).expect("session").services,
        vec!["up".to_string()]
    );
}

#[test]
fn a_reload_that_drops_the_vault_leaves_an_empty_session_that_still_loads() {
    let f = fixture(FULL);
    let elsewhere = r#"{"vaults":[{"name":"elsewhere","services":[{"name":"up","host":"api.example.com","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"always"}]}]}"#;
    std::fs::write(&f.config_path, elsewhere).expect("config");
    let report = f.console.reload("test").expect("reload");
    assert_eq!(report.sessions_changed.len(), 1);
    let session = f.console.session(&f.id).expect("session");
    assert!(session.services.is_empty());
    assert!(session.grants.is_empty());
    match start(&f, "GET", "/v1/a") {
        Start::Stop(stop) => assert_eq!(stop.status, 403),
        _ => panic!("a session in a removed vault is still served"),
    }
    drop(f.console);
    let again = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(again.session(&f.id).is_some());
}

#[test]
fn an_invalid_reload_keeps_the_old_config_and_is_audited() {
    let f = fixture(FULL);
    let before = f.console.session(&f.id).expect("session");
    for (bad, why) in [
        ("{not json".to_string(), "trust config"),
        (FULL.replace("other.token", "gone.token"), "gone.token"),
        (
            FULL.replace(
                r#""value_file":"other.token""#,
                r#""secret":"EXAMPLE_SECRET""#,
            ),
            "no secret store",
        ),
    ] {
        std::fs::write(&f.config_path, &bad).expect("config");
        let err = f.console.reload("test").expect_err("bad config");
        assert!(err.is_invalid());
        assert!(err.message().contains(why), "{why}: {}", err.message());
        assert_eq!(f.console.vaults()[0].services.len(), 2);
        let after = f.console.session(&f.id).expect("session");
        assert_eq!(after.services, before.services);
        held(start_on(&f, OTHER, "GET", "/x"));
        for approval in f.console.approvals() {
            if approval.state == ApprovalState::Waiting {
                f.console.deny(&approval.id, EMAIL).expect("deny");
            }
        }
    }
    let log = audit(&f);
    assert_eq!(events(&log, "config_reload_failed").len(), 3);
    assert!(events(&log, "config_reload").is_empty());

    // Without a config file to read, a reload is refused too.
    let state = temp_dir("boopie-ops-nopath");
    let config = TrustConfig::parse(FULL.as_bytes()).expect("config");
    let console = Console::open(
        config,
        &state,
        &f.creds,
        OpenOpts::new(ORIGIN, "127.0.0.1:9"),
    )
    .expect("console");
    assert!(console.reload("test").is_err());
}

// ---- admin page forms ------------------------------------------------------

fn empty_body() -> RequestBody {
    RequestBody::new(Empty::<Bytes>::new())
}

async fn send(console: &Arc<Console>, req: HttpRequest<RequestBody>) -> Response<BoxBody> {
    router(Arc::clone(console))
        .oneshot(req)
        .await
        .expect("infallible")
}

fn get(path: &str) -> HttpRequest<RequestBody> {
    HttpRequest::builder()
        .method("GET")
        .uri(path)
        .header(APPROVER_HEADER, EMAIL)
        .body(empty_body())
        .expect("request")
}

fn post(path: &str, approver: bool, origin: bool, body: &str) -> HttpRequest<RequestBody> {
    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if approver {
        builder = builder.header(APPROVER_HEADER, EMAIL);
    }
    if origin {
        builder = builder
            .header(header::ORIGIN, ORIGIN)
            .header("sec-fetch-site", "same-origin");
    }
    builder
        .body(RequestBody::new(Full::new(Bytes::from(body.to_owned()))))
        .expect("request")
}

async fn text(resp: Response<BoxBody>) -> String {
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

fn csrf_for(html: &str, action: &str) -> String {
    let start = html.find(&format!("action=\"{action}\"")).expect("form");
    let rest = &html[start..];
    let marker = "name=\"csrf\" value=\"";
    let at = rest.find(marker).expect("csrf") + marker.len();
    rest[at..at + rest[at..].find('"').expect("end")].to_owned()
}

async fn status(console: &Arc<Console>, req: HttpRequest<RequestBody>) -> StatusCode {
    send(console, req).await.status()
}

#[tokio::test]
async fn the_new_forms_need_the_approver_origin_and_a_fresh_token() {
    let f = fixture(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    let id = hold.approval_id.clone();
    let page = text(send(&f.console, get(&format!("/approvals/{id}"))).await).await;
    for button in [
        "Approve once",
        "Approve for N minutes",
        "Approve and remember",
        "Deny",
    ] {
        assert!(page.contains(button), "{button}: {page}");
    }
    let action = format!("/approvals/{id}/approve");
    let csrf = csrf_for(&page, &action);
    let body = format!("csrf={csrf}&mode=window&minutes=10");
    assert_eq!(
        status(&f.console, post(&action, false, true, &body)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&f.console, post(&action, true, false, &body)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(
            &f.console,
            post(&action, true, true, "csrf=nope&mode=window&minutes=10")
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(
            &f.console,
            post(
                &action,
                true,
                true,
                &format!("csrf={csrf}&mode=window&minutes=500")
            )
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert!(f.console.windows().is_empty());
    assert_eq!(
        status(&f.console, post(&action, true, true, &body)).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(f.console.windows().len(), 1);
    assert_eq!(
        status(&f.console, post(&action, true, true, &body)).await,
        StatusCode::FORBIDDEN
    );
    let done = text(send(&f.console, get(&format!("/approvals/{id}"))).await).await;
    assert!(done.contains("for this call and 10 minutes"), "{done}");

    // The revoke form is on the overview and the session page. Its token
    // is bound to that one window.
    let revoke = format!("/sessions/{}/windows/revoke", f.id);
    let overview = text(send(&f.console, get("/")).await).await;
    assert!(overview.contains("Approval windows"), "{overview}");
    let csrf = csrf_for(&overview, &revoke);
    let form = format!("csrf={csrf}&service=up&tool=read");
    assert_eq!(
        status(&f.console, post(&revoke, false, true, &form)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&f.console, post(&revoke, true, false, &form)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(
            &f.console,
            post(
                &revoke,
                true,
                true,
                &format!("csrf={csrf}&service=up&tool=write")
            )
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(f.console.windows().len(), 1);
    let session_page = text(send(&f.console, get(&format!("/sessions/{}", f.id))).await).await;
    let csrf = csrf_for(&session_page, &revoke);
    let form = format!("csrf={csrf}&service=up&tool=read");
    assert_eq!(
        status(&f.console, post(&revoke, true, true, &form)).await,
        StatusCode::SEE_OTHER
    );
    assert!(f.console.windows().is_empty());

    // Approve and remember, through the page.
    let hold = held(start(&f, "GET", "/v1/b"));
    let id = hold.approval_id.clone();
    let page = text(send(&f.console, get(&format!("/approvals/{id}"))).await).await;
    let action = format!("/approvals/{id}/approve");
    let csrf = csrf_for(&page, &action);
    let body = format!("csrf={csrf}&mode=remember");
    assert_eq!(
        status(&f.console, post(&action, true, false, &body)).await,
        StatusCode::FORBIDDEN
    );
    assert!(f.console.session(&f.id).expect("session").grants.is_empty());
    assert_eq!(
        status(&f.console, post(&action, true, true, &body)).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(f.console.session(&f.id).expect("session").grants.len(), 1);

    // A call held by an approval rule offers only Approve once.
    let hold = held(start(&f, "POST", "/v1/danger"));
    let page = text(send(&f.console, get(&format!("/approvals/{}", hold.approval_id))).await).await;
    assert!(page.contains("Approve once"));
    assert!(!page.contains("Approve for N minutes"));
    assert!(!page.contains("Approve and remember"));
}

// ---- operator socket -------------------------------------------------------

#[test]
fn only_root_and_the_console_user_may_connect() {
    assert!(admin_socket::allowed(0, 1000));
    assert!(admin_socket::allowed(1000, 1000));
    assert!(!admin_socket::allowed(1001, 1000));
    assert!(!admin_socket::allowed(65534, 0));
}

#[test]
fn the_operator_socket_needs_a_private_directory() {
    let dir = temp_dir("boopie-ops-open");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = dir.join("admin.sock");
    let err = admin_socket::bind(path.to_str().expect("path")).expect_err("open dir");
    assert!(err.contains("0700"), "{err}");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let _listener = admin_socket::bind(path.to_str().expect("path")).expect("bind");
    let mode = std::fs::metadata(&path)
        .expect("socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

async fn ask(path: &std::path::Path, request: Request) -> admin_api::Reply {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || crate::admin_cli::call(&path, &request))
        .await
        .expect("join")
        .expect("reply")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_operator_socket_answers_each_request() {
    let f = fixture(FULL);
    let dir = temp_dir("boopie-ops-sock");
    let path = dir.join("admin.sock");
    let listener = admin_socket::bind(path.to_str().expect("path")).expect("bind");
    let listener = tokio::net::UnixListener::from_std(listener).expect("listener");
    tokio::spawn(serve_admin_socket(Arc::clone(&f.console), listener));
    let me = format!("uid:{}", rustix::process::geteuid().as_raw());

    let listed = ask(&path, Request::SessionsList).await;
    assert!(listed.ok);
    let sessions: Vec<admin_api::SessionInfo> =
        serde_json::from_value(listed.result.expect("result")).expect("sessions");
    assert_eq!(sessions.len(), 1);

    let created = ask(
        &path,
        Request::SessionCreate {
            label: "cli".into(),
            vault: "lab".into(),
            services: vec!["up".into()],
            hours: 3,
        },
    )
    .await;
    let created: admin_api::Created =
        serde_json::from_value(created.result.expect("result")).expect("created");
    assert_eq!(created.token.len(), 64);
    assert_eq!(created.session.started_by, me);
    let stored = std::fs::read_to_string(f.state.join("sessions.json")).expect("sessions");
    assert!(!stored.contains(&created.token));
    let log = std::fs::read_to_string(f.state.join("audit.log")).expect("audit");
    assert!(!log.contains(&created.token));

    let cli = created.session.id.clone();
    for request in [
        Request::ServicesAdd {
            id: cli.clone(),
            services: vec!["other".into()],
        },
        Request::GrantSet {
            id: cli.clone(),
            target: "up/read".into(),
            permission: Permission::Never,
        },
        Request::GrantRevoke {
            id: cli.clone(),
            target: "up/read".into(),
        },
        Request::ServicesRemove {
            id: cli.clone(),
            services: vec!["other".into()],
        },
        Request::SessionExtend {
            id: cli.clone(),
            hours: 10,
        },
    ] {
        let reply = ask(&path, request.clone()).await;
        assert!(reply.ok, "{request:?}: {:?}", reply.message);
    }
    let got = ask(&path, Request::SessionGet { id: cli.clone() }).await;
    let got: admin_api::SessionInfo =
        serde_json::from_value(got.result.expect("result")).expect("session");
    assert_eq!(got.services, vec!["up".to_string()]);
    assert!(got.grants.is_empty());

    // Body context is confined to the waiting page, not the operator socket.
    let start_call = f.console.start_inner(
        &f.token,
        false,
        "GET",
        HOST,
        "/v1/a",
        "",
        preview::Body {
            bytes: br#"{"action":"deploy","token":"canary-approval"}"#,
            headers: &[("content-type".into(), "application/json".into())],
        },
        None,
        None,
        &mut None,
    );
    let hold = held(start_call);
    let approval = f.console.approval(&hold.approval_id).expect("waiting");
    assert!(approval.preview.expect("masked").contains("deploy"));
    let approvals = ask(&path, Request::ApprovalsList).await;
    let result = approvals.result.as_ref().expect("result").to_string();
    assert!(!result.contains("deploy") && !result.contains("canary-approval"));
    let approvals: Vec<admin_api::ApprovalInfo> =
        serde_json::from_value(approvals.result.expect("result")).expect("approvals");
    let waiting = approvals
        .iter()
        .find(|a| a.id == hold.approval_id)
        .expect("listed");
    assert_eq!(waiting.offers, vec!["once", "window", "remember"]);
    let approved = ask(
        &path,
        Request::ApprovalApprove {
            id: hold.approval_id.clone(),
            minutes: Some(5),
            remember: false,
        },
    )
    .await;
    let approved: admin_api::ApprovalInfo =
        serde_json::from_value(approved.result.expect("result")).expect("approval");
    assert_eq!(approved.state, "approved");
    assert_eq!(approved.mode.as_deref(), Some("window"));
    assert_eq!(approved.by, me);
    assert!(forwarded(start(&f, "GET", "/v1/b")).via_window);
    let windows = ask(&path, Request::WindowsList).await;
    let windows: Vec<admin_api::WindowInfo> =
        serde_json::from_value(windows.result.expect("result")).expect("windows");
    assert_eq!(windows.len(), 1);
    let revoked = ask(
        &path,
        Request::WindowRevoke {
            session: f.id.clone(),
            target: "up/read".into(),
        },
    )
    .await;
    assert!(revoked.ok);
    let denied_hold = held(start(&f, "GET", "/v1/b"));
    let denied = ask(
        &path,
        Request::ApprovalDeny {
            id: denied_hold.approval_id.clone(),
        },
    )
    .await;
    assert!(denied.ok);

    // Errors carry a kind the CLI turns into an exit code.
    let missing = ask(&path, Request::SessionEnd { id: "c".repeat(32) }).await;
    assert_eq!(missing.error, Some(ErrorKind::NotFound));
    let bad = ask(
        &path,
        Request::SessionExtend {
            id: cli.clone(),
            hours: 9999,
        },
    )
    .await;
    assert_eq!(bad.error, Some(ErrorKind::BadRequest));

    let ended = ask(&path, Request::SessionEnd { id: cli.clone() }).await;
    assert!(ended.ok);
    let reload = ask(&path, Request::Reload).await;
    assert!(reload.ok, "{:?}", reload.message);

    // A line that is not a request.
    let raw = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut stream = std::os::unix::net::UnixStream::connect(&path).expect("connect");
            stream.write_all(b"hello\n").expect("write");
            let mut out = String::new();
            stream.read_to_string(&mut out).expect("read");
            out
        })
        .await
        .expect("join")
    };
    let reply: admin_api::Reply = serde_json::from_str(raw.trim()).expect("reply");
    assert_eq!(reply.error, Some(ErrorKind::BadRequest));

    let log = audit(&f);
    for event in [
        "session_create",
        "session_services",
        "grant",
        "grant_revoke",
        "session_expiry",
        "session_end",
        "approve",
        "deny",
        "window_open",
        "window_revoke",
        "config_reload",
    ] {
        assert!(
            events(&log, event)
                .iter()
                .any(|line| line["by"] == me.as_str()),
            "{event} by {me}"
        );
    }
}
