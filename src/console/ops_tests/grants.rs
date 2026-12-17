//! Grants across policy changes, upgrades and explicit operator actions.

use super::*;
use crate::agent_cli::Format;

fn grant(f: &Fix, tool: Option<&str>, permission: Permission) {
    f.console
        .grant(&f.id, EMAIL, "up", tool.map(str::to_owned), permission)
        .expect("grant");
}

fn reload(f: &Fix, config: &str) -> ReloadReport {
    std::fs::write(&f.config_path, config).expect("config");
    f.console.reload("test").expect("reload")
}

fn denied(start: Start) {
    assert!(matches!(start, Start::Stop(Stop { status: 403, .. })));
}

fn check(f: &Fix, method: &str, path: &str) -> crate::agent_api::CheckReport {
    let Ok(report) = f
        .console
        .check_call(&f.token, "/.boopie/v1/check", method, HOST, path)
    else {
        panic!("check refused");
    };
    report
}

#[test]
fn body_rules_survive_windows_grants_release_and_the_send_fence() {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["rules"] = json!([{"name":"guard", "path":"/v1/*", "action":"block",
        "json_equals":{"pointer":"/action", "value":"remove"}}]);
    config["vaults"][0]["rules"] = json!([{"name":"ask", "path":"/v1/*", "action":"approval",
        "json_equals":{"pointer":"/action", "value":"edit"}}]);
    let f = fixture(&config.to_string());
    let path = "/v1/a";
    let send = |action: &str| {
        f.console.start_request(
            &f.token,
            "POST",
            HOST,
            path,
            "",
            json!({"action":action}).to_string().as_bytes(),
        )
    };
    let first = held(send("read"));
    f.console
        .approve(
            &first.approval_id,
            EMAIL,
            ApproveMode::Window { minutes: 1 },
        )
        .expect("window");
    let permit = forwarded(send("read"));
    assert!(f.console.fence(&permit, "POST", path));
    denied(send("remove"));
    denied(start(&f, "POST", path));
    let report = check(&f, "POST", path);
    assert_eq!(
        (report.outcome, report.reason.as_str()),
        (Outcome::Deny, "body_unavailable")
    );
    let edit = held(send("edit"));
    assert!(
        !f.console
            .approval(&edit.approval_id)
            .expect("held")
            .standing
    );
    f.console
        .approve(&edit.approval_id, EMAIL, ApproveMode::Once)
        .expect("once");
    let Ok(approved) = f
        .console
        .release_request(&f.id, "POST", HOST, path, edit.evidence)
    else {
        panic!("release")
    };
    grant(&f, None, Permission::Always);
    denied(send("remove"));
    denied(start(&f, "POST", path));
    let held = held(send("edit"));
    f.console
        .approve(&held.approval_id, EMAIL, ApproveMode::Once)
        .expect("once");
    reload(&f, &config.to_string());
    assert!(f.console.fence(&approved, "POST", path));
    // A changed rule of the same name cannot use the old non-match bit.
    config["rules"][0]["json_equals"]["value"] = json!("edit");
    reload(&f, &config.to_string());
    assert!(!f.console.fence(&approved, "POST", path));
    assert!(
        f.console
            .release_request(&f.id, "POST", HOST, path, held.evidence)
            .is_err()
    );
    denied(send("edit"));
    forwarded(send("remove"));
}

#[test]
fn legacy_never_applies_to_every_tool_without_being_rebound() {
    let mut f = fixture(FULL);
    let mut file = session_file(&f);
    file["sessions"][0]["grants"] = json!([{"service":"up", "tool":"write", "permission":"never"}]);
    std::fs::write(f.state.join("sessions.json"), file.to_string()).expect("legacy");
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("upgrade");
    assert_eq!(session_file(&f), file);
    assert_eq!(events(&audit(&f), "grant_limited")[0]["tool"], "write");
    for method in ["GET", "POST"] {
        denied(start(&f, method, "/v1/a"));
        let report = check(&f, method, "/v1/a");
        assert_eq!((report.step, report.outcome), (3, Outcome::Deny));
    }
    let Ok(report) = f.console.session_report(&f.token, "/.boopie/v1/session") else {
        panic!("session refused");
    };
    let up = report.services.iter().find(|s| s.name == "up").expect("up");
    assert_eq!(up.permission, Permission::Never);
    assert!(up.tools.iter().all(|t| t.permission == Permission::Never));
    held(start_on(&f, OTHER, "GET", "/"));
    // A fresh grant elsewhere cannot cancel the stale restriction.
    grant(&f, Some("read"), Permission::Always);
    denied(start(&f, "GET", "/v1/a"));
    f.console
        .revoke_grant(&f.id, EMAIL, "up", Some("write"))
        .expect("revoke");
    forwarded(start(&f, "GET", "/v1/a"));
}

#[test]
fn current_whole_grants_cannot_open_unmatched_paths_but_restrict_allow_rules() {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["services"][0]["rules"] =
        json!([{"name":"health", "path":"/health", "action":"allow"}]);
    let f = fixture(&config.to_string());
    for permission in [Permission::Always, Permission::Approval] {
        grant(&f, None, permission);
        denied(start(&f, "GET", "/other"));
        assert!(
            f.console
                .release_request(&f.id, "GET", HOST, "/other", Arc::default())
                .is_err()
        );
        let report = check(&f, "GET", "/other");
        assert_eq!(
            (report.step, report.reason.as_str()),
            (8, "no_matching_tool")
        );
    }
    let hold = held(start(&f, "GET", "/health"));
    assert_eq!(check(&f, "GET", "/health").step, 5);
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Once)
        .expect("once");
    assert!(
        f.console
            .release_request(&f.id, "GET", HOST, "/health", hold.evidence)
            .is_ok()
    );
}

#[test]
fn adding_tools_keeps_the_approval_requirement_but_not_access_to_unmatched_paths() {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["services"][1]["permission"] = json!("always");
    let mut f = fixture(&config.to_string());
    f.console
        .grant(&f.id, EMAIL, "other", None, Permission::Approval)
        .expect("grant");
    config["vaults"][0]["services"][1]["tools"] =
        json!([{"name":"read", "path":"/read", "permission":"always"}]);
    let report = reload(&f, &config.to_string());
    assert_eq!(report.sessions_changed[0].limited_grants, ["other"]);
    let verify = |f: &Fix| {
        held(start_on(f, OTHER, "GET", "/read"));
        denied(start_on(f, OTHER, "GET", "/other"));
        assert!(
            f.console
                .release_request(&f.id, "GET", OTHER, "/other", Arc::default())
                .is_err()
        );
    };
    verify(&f);
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    verify(&f);
}

#[tokio::test]
async fn renamed_tool_restrictions_are_visible_and_revocable_from_both_interfaces() {
    for via_cli in [true, false] {
        let mut f = fixture(FULL);
        grant(&f, Some("write"), Permission::Never);
        grant(&f, None, Permission::Approval);
        let report = reload(&f, &FULL.replace("\"write\"", "\"post\""));
        assert_eq!(
            report.sessions_changed[0].limited_grants,
            ["up/write", "up"]
        );
        assert_eq!(
            events(&audit(&f), "config_reload")[0]["sessions_changed"][0]["limited_grants"],
            json!(["up/write", "up"])
        );
        denied(start(&f, "POST", "/v1/a"));
        drop(f.console);
        f.console = open(&f.state, &f.creds, &f.config_path).expect("restart after rename");
        denied(start(&f, "POST", "/v1/a"));
        let page = text(send(&f.console, get(&format!("/sessions/{}", f.id))).await).await;
        assert!(page.contains("up / write: Never (stale: limits every call"));
        for request in [
            Request::SessionGet { id: f.id.clone() },
            Request::GrantsList { id: f.id.clone() },
        ] {
            let reply = admin_socket::dispatch(&f.console, request.clone(), EMAIL);
            for format in [Format::Json, Format::Table, Format::Tsv] {
                let out = crate::admin_cli::render(&request, &reply, format).stdout;
                assert!(out.contains("write") && out.contains("stale"), "{out}");
                assert!(!out.contains("basis"));
            }
        }
        if via_cli {
            let req = Request::GrantRevoke {
                id: f.id.clone(),
                target: "up/write".into(),
            };
            assert!(admin_socket::dispatch(&f.console, req, EMAIL).ok);
        } else {
            let action = format!("/sessions/{}/revoke", f.id);
            let token = csrf_for(&page, &action);
            let body = format!("csrf={token}&service=up&tool=write");
            assert_eq!(
                status(&f.console, post(&action, true, true, &body)).await,
                StatusCode::SEE_OTHER
            );
        }
        assert_eq!(check(&f, "POST", "/v1/a").step, 5);
        held(start(&f, "POST", "/v1/a"));
    }
}

#[test]
fn moving_a_path_cannot_escape_never_and_reverting_restores_the_original_scope() {
    let f = fixture(FULL);
    grant(&f, Some("write"), Permission::Never);
    let mut changed: Value = serde_json::from_str(FULL).expect("config");
    let tools = &mut changed["vaults"][0]["services"][0]["tools"];
    tools[1]["path"] = json!("/v2/*");
    tools
        .as_array_mut()
        .expect("tools")
        .push(json!({"name":"post", "path":"/v1/*", "methods":["POST"], "permission":"always"}));
    reload(&f, &changed.to_string());
    denied(start(&f, "POST", "/v1/a"));
    denied(start(&f, "GET", "/v1/a"));
    reload(&f, FULL);
    denied(start(&f, "POST", "/v1/a"));
    held(start(&f, "GET", "/v1/a"));
    assert!(!f.console.session(&f.id).expect("session").grants[0].stale);
    reload(&f, &changed.to_string());
    grant(&f, Some("write"), Permission::Never);
    forwarded(start(&f, "POST", "/v1/a"));
    denied(start(&f, "POST", "/v2/a"));
}

#[test]
fn stale_grants_only_tighten_policy_before_and_after_approval() {
    let mut changed: Value = serde_json::from_str(FULL).expect("config");
    let service = &mut changed["vaults"][0]["services"][0];
    service["tools"][0]["permission"] = json!("always");
    service["tools"][1]["permission"] = json!("never");
    service["rules"] = json!([
        {"name":"health", "path":"/health", "action":"allow"},
        {"name":"ask", "path":"/v1/ask", "action":"approval"},
        {"name":"blocked", "path":"/v1/blocked", "action":"block"}
    ]);
    for tool in [None, Some("write")] {
        for permission in [Permission::Always, Permission::Approval, Permission::Never] {
            let f = fixture(FULL);
            grant(&f, tool, permission);
            reload(&f, &changed.to_string());
            let inner = lock(&f.console.inner);
            let session = inner.sessions.get(&f.id).expect("session");
            let mut plain = session.clone();
            plain.grants.clear();
            for method in ["GET", "POST"] {
                for path in ["/v1/a", "/v1/ask", "/v1/blocked", "/health", "/unmatched"] {
                    for approved in [false, true] {
                        let query = policy::Query {
                            method,
                            host: HOST,
                            path,
                            now: unix_now(),
                            approved,
                            standing: false,
                            evidence: None,
                        };
                        let rank = |s: &Session| match policy::evaluate(
                            &inner.config,
                            s,
                            query,
                            &inner.rates,
                        ) {
                            Verdict::Forward(_) => 0,
                            Verdict::Hold(_) => 1,
                            Verdict::Deny { .. } | Verdict::RateLimited(_) => 2,
                        };
                        assert!(
                            rank(session) >= rank(&plain),
                            "{permission:?} {tool:?} {method} {path} approved={approved}"
                        );
                    }
                }
            }
        }
    }
}
