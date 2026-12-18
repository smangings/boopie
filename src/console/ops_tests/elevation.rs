use super::*;
use crate::agent_api::ElevationRequest;
use crate::console::elevation::Wait;
use crate::session_client::RunScope;

fn input() -> ElevationRequest {
    ElevationRequest {
        service: "up".into(),
        tool: Some("read".into()),
        minutes: 30,
        reason: "Review inventory".into(),
    }
}

fn request(f: &Fix) -> Wait {
    f.console
        .request_window(&f.token, input())
        .unwrap_or_else(|stop| panic!("{}", stop.message))
}

#[test]
fn only_an_assigned_unprotected_permission_hold_is_eligible() {
    let f = fixture(FULL);
    let c = &f.console;
    let refused = |target: ElevationRequest| {
        let Err(stop) = c.request_window(&f.token, target) else {
            panic!("accepted")
        };
        assert_eq!(
            (stop.status, stop.message.as_str()),
            (403, "window request refused")
        );
    };
    refused(ElevationRequest {
        tool: None,
        ..input()
    });
    refused(ElevationRequest {
        tool: Some("unknown".into()),
        ..input()
    });
    refused(ElevationRequest {
        service: "other".into(),
        ..input()
    });
    refused(ElevationRequest {
        service: "unknown".into(),
        ..input()
    });
    for p in [Permission::Always, Permission::Never] {
        c.grant(&f.id, EMAIL, "up", read().tool, p).expect("grant");
        refused(input());
    }
    c.remove_services(&f.id, EMAIL, &["up".into()])
        .expect("remove");
    refused(input());
    c.stop_session(&f.id, EMAIL).expect("stop");
    refused(ElevationRequest {
        service: "other".into(),
        tool: None,
        ..input()
    });
    assert!(lock(&c.inner).pending.is_empty());
    for flag in ["step_up", "two_person"] {
        let mut config: Value = serde_json::from_str(FULL).expect("trust");
        config["vaults"][0]["services"][0][flag] = json!(true);
        let f = fixture(&config.to_string());
        assert!(f.console.request_window(&f.token, input()).is_err());
    }
    let mut canary = serde_json::from_str::<Value>(FULL).expect("trust");
    let service = &mut canary["vaults"][0]["services"][0];
    service
        .as_object_mut()
        .expect("service")
        .remove("credential");
    service["canary"] = json!("alert");
    let cfg = TrustConfig::parse(canary.to_string().as_bytes()).expect("canary");
    let f = fixture(FULL);
    lock(&f.console.inner).config = Arc::new(cfg);
    assert!(f.console.request_window(&f.token, input()).is_err());
}

#[tokio::test]
async fn page_requires_the_right_voter_origin_csrf_and_fixed_action() {
    let mut config: Value = serde_json::from_str(FULL).expect("trust");
    config["vaults"][0]["approvers"] = json!([EMAIL, "backup"]);
    let f = fixture(&config.to_string());
    let c = &f.console;
    let mut wait = request(&f);
    let id = &wait.id;
    assert!(c.request_window(&f.token, input()).is_err());
    assert!(c.approvals().is_empty());
    assert!(c.approve_requested(id, "outside").is_err());
    let path = format!("/approvals/{id}");
    let action = format!("{path}/approve");
    let mut outsider = get(&path);
    outsider
        .headers_mut()
        .insert(APPROVER_HEADER, "outside".parse().expect("actor"));
    assert_eq!(status(c, outsider).await, StatusCode::NOT_FOUND);
    for mode in [
        "remember",
        "once",
        "window&minutes=30",
        "requested&minutes=120",
    ] {
        let html = text(send(c, get(&path)).await).await;
        let form = format!("csrf={}&mode={mode}", csrf_for(&html, &action));
        assert_eq!(
            status(c, post(&action, true, true, &form)).await,
            StatusCode::BAD_REQUEST
        );
    }
    let form = "csrf=wrong&mode=requested";
    for (login, origin) in [(false, true), (true, false), (true, true)] {
        assert_eq!(
            status(c, post(&action, login, origin, form)).await,
            StatusCode::FORBIDDEN
        );
    }
    let before = session_file(&f);
    c.approve_requested(id, EMAIL).expect("approved");
    assert!(wait.rx.try_recv().expect("decision").is_some());
    assert!(c.approve_requested(id, EMAIL).is_err());
    assert!(c.request_window(&f.token, input()).is_err());
    assert_eq!(before, session_file(&f));
    c.revoke_window(&f.id, &read(), EMAIL).expect("revoke");
    assert_eq!(events(&audit(&f), "window_revoke")[0]["approval"], *id);
    assert!(!format!("{:?}", audit(&f)).contains("inventory"));
}

#[test]
fn requested_window_expires_before_dispatch_and_leaves_rules_and_grants_intact() {
    let mut config: Value = serde_json::from_str(FULL).expect("trust");
    config["rules"] = json!([
        {"name":"blocked","path":"/v1/private","action":"block"},
        {"name":"limit","path":"/v1/once","action":"rate_limit","max_requests":1,"window_secs":86400}
    ]);
    let f = fixture(&config.to_string());
    let c = &f.console;
    c.grant(
        &f.id,
        EMAIL,
        "up",
        Some("write".into()),
        Permission::Approval,
    )
    .expect("grant");
    let before = session_file(&f);
    let check = || {
        c.check_call(&f.token, "check", "POST", HOST, "/v1/items")
            .ok()
            .expect("check")
            .outcome
    };
    assert_eq!(check(), Outcome::Approval);
    let wait = c
        .request_window(
            &f.token,
            ElevationRequest {
                tool: Some("write".into()),
                ..input()
            },
        )
        .ok()
        .expect("request");
    c.approve_requested(&wait.id, EMAIL).expect("approve");
    assert_eq!(check(), Outcome::Allow);
    assert!(matches!(
        start(&f, "POST", "/v1/private"),
        Start::Stop(Stop { status: 403, .. })
    ));
    held(start(&f, "GET", "/v1/items"));
    held(start(&f, "POST", "/v1/danger"));
    let permit = forwarded(start(&f, "POST", "/v1/once"));
    assert!(c.fence(&permit, "POST", "/v1/once"));
    assert!(matches!(
        start(&f, "POST", "/v1/once"),
        Start::Stop(Stop { status: 429, .. })
    ));
    c.end_windows_now();
    assert!(!c.fence(&permit, "POST", "/v1/once"));
    assert_eq!(check(), Outcome::Approval);
    c.housekeeping();
    assert_eq!(session_file(&f), before);
    let log = audit(&f);
    for event in ["window_open", "window_end"] {
        assert_eq!(events(&log, event)[0]["approval"], wait.id);
    }
}

#[tokio::test]
async fn lost_or_stale_requests_never_commit() {
    for change in [
        "reload",
        "grant",
        "expiry",
        "audit",
        "disconnect",
        "pause",
        "remove",
        "deadline",
    ] {
        let f = fixture(FULL);
        let c = &f.console;
        let wait = request(&f);
        match change {
            "reload" => {
                std::fs::write(&f.config_path, REDUCED).expect("write");
                c.reload(EMAIL).expect("reload");
            }
            "grant" => {
                c.grant(&f.id, EMAIL, "up", None, Permission::Never)
                    .expect("deny");
                c.revoke_grant(&f.id, EMAIL, "up", None).expect("undo");
            }
            "expiry" => c.set_hours(&f.id, EMAIL, 1).expect("edit"),
            "audit" => c.audit.fail_next_sync(),
            "disconnect" => drop(wait.rx),
            "pause" => {
                c.kill_switch(crate::admin_api::SwitchAction::On, None, EMAIL)
                    .await
                    .expect("pause");
            }
            "remove" => c
                .remove_services(&f.id, EMAIL, &["up".into()])
                .expect("remove"),
            "deadline" => {
                lock(&c.inner).commit_hook = Some(Box::new(|stage, p, _| {
                    if stage == quorum::Stage::Audited {
                        p.deadline = Instant::now();
                    }
                }))
            }
            _ => unreachable!(),
        }
        assert!(c.approve_requested(&wait.id, EMAIL).is_err(), "{change}");
        assert!(c.approve_requested(&wait.id, EMAIL).is_err());
        assert!(lock(&c.inner).pending.is_empty());
        assert!(c.windows().is_empty());
        assert!(events(&audit(&f), "window_open").is_empty());
    }
}

#[test]
fn restart_does_not_restore_a_window_or_its_reason() {
    let f = fixture(FULL);
    let wait = request(&f);
    f.console
        .approve_requested(&wait.id, EMAIL)
        .expect("approve");
    assert_eq!(f.console.windows().len(), 1);
    drop(f.console);
    let c = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(c.windows().is_empty());
    assert!(c.approvals_for(EMAIL).is_empty());
    assert_eq!(
        c.check_call(&f.token, "check", "GET", HOST, "/v1/a")
            .ok()
            .expect("check")
            .outcome,
        Outcome::Approval
    );
}

#[test]
fn machine_and_run_windows_stay_within_one_session_and_its_lifetime() {
    let f = fixture(FULL);
    let c = &f.console;
    let key = c
        .create_machine(EMAIL, "worker", "lab".into(), vec!["up".into()], 2, 90)
        .expect("machine");
    let machine = c.machine_session(&key, &["up".into()], 1).expect("session");
    let run = c
        .run_session(&key, RunScope::Services(vec!["up".into()]))
        .expect("run");
    for token in [&run, &machine] {
        let missing = ElevationRequest {
            service: "other".into(),
            tool: None,
            ..input()
        };
        assert!(c.request_window(token, missing).is_err());
        let mut wait = c
            .request_window(
                token,
                ElevationRequest {
                    minutes: 120,
                    ..input()
                },
            )
            .ok()
            .expect("request");
        c.approve_requested(&wait.id, EMAIL).expect("approve");
        let end = lock(&c.inner)
            .sessions
            .find_token(token)
            .expect("session")
            .ends_unix;
        assert_eq!(
            wait.rx
                .try_recv()
                .expect("decision")
                .expect("window")
                .until_unix,
            end
        );
        assert_eq!(
            c.check_call(token, "check", "GET", HOST, "/v1/a")
                .ok()
                .expect("check")
                .outcome,
            Outcome::Allow
        );
        assert_eq!(
            c.check_call(&f.token, "check", "GET", HOST, "/v1/a")
                .ok()
                .expect("check")
                .outcome,
            Outcome::Approval
        );
    }
    c.end_run(&run).expect("end");
    assert_eq!(c.windows().len(), 1);
    assert!(c.request_window(&run, input()).is_err());
    let log = format!("{:?}", audit(&f));
    for sentinel in [
        key.as_str(),
        run.as_str(),
        machine.as_str(),
        "up-value",
        "inventory",
    ] {
        assert!(!log.contains(sentinel));
    }
}
