use super::*;

mod outcomes;
mod passkeys;
use outcomes::{approval, terminal};

const SECOND: &str = "b@example.com";
const OUTSIDE: &str = "c@example.com";

fn protected() -> Value {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["approvers"] = json!([EMAIL, SECOND]);
    config["vaults"][0]["services"][0]["two_person"] = json!(true);
    config
}

fn as_actor(mut req: HttpRequest<RequestBody>, actor: &str) -> HttpRequest<RequestBody> {
    req.headers_mut()
        .insert(APPROVER_HEADER, actor.parse().expect("identity"));
    req
}

#[test]
fn invalid_lists_never_mean_everyone() {
    let mut config = protected();
    for bad in [
        json!(null),
        json!([]),
        json!([EMAIL]),
        json!([EMAIL, "A@example.com"]),
        json!(["", SECOND]),
        json!(["a,b", SECOND]),
        json!(["uid:0", SECOND]),
        json!([" a", SECOND]),
    ] {
        config["vaults"][0]["approvers"] = bad;
        assert!(TrustConfig::parse(config.to_string().as_bytes()).is_err());
    }
}

#[tokio::test]
async fn the_gate_identity_controls_visibility_decisions_and_grants() {
    let mut config = protected();
    let mut other = config["vaults"][0].clone();
    other["name"] = json!("separate");
    other["approvers"] = json!([OUTSIDE, "d@example.com"]);
    config["vaults"].as_array_mut().expect("vaults").push(other);
    let f = fixture(&config.to_string());
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    let path = format!("/approvals/{id}");
    let action = format!("{path}/approve");
    let page = text(send(&f.console, get(&path)).await).await;
    assert!(page.contains("0 of 2") && page.contains("Approve once"));
    assert!(!page.contains("Approve for") && !page.contains("remember"));
    assert!(!page.contains(&f.token) && !page.contains("up-value"));
    let outsider = text(send(&f.console, as_actor(get("/"), OUTSIDE)).await).await;
    assert!(!outsider.contains(id));
    assert_eq!(
        status(&f.console, as_actor(get(&path), OUTSIDE)).await,
        StatusCode::NOT_FOUND
    );
    for actor in [OUTSIDE, "uid:0"] {
        assert!(
            f.console
                .grant(&f.id, actor, "up", None, Permission::Always)
                .is_err()
        );
        assert!(
            f.console
                .remove_services(&f.id, actor, &["up".into()])
                .is_err()
        );
        assert!(f.console.deny(id, actor).is_err());
        assert!(f.console.approve(id, actor, ApproveMode::Once).is_err());
    }
    assert!(f.console.approvals().is_empty());
    assert!(
        !admin_socket::dispatch(
            &f.console,
            Request::ApprovalApprove {
                id: id.clone(),
                minutes: None,
                remember: false
            },
            "uid:0"
        )
        .await
        .ok
    );
    // Even with a valid, identity-bound CSRF token, a nonmember cannot vote.
    for (actor, mode) in [
        (OUTSIDE, "once"),
        (EMAIL, "remember"),
        (EMAIL, "window&minutes=1"),
    ] {
        let csrf = f.console.issue_csrf(&format!("approval:{id}"), actor);
        let req = as_actor(
            post(&action, true, true, &format!("csrf={csrf}&mode={mode}")),
            actor,
        );
        assert!(status(&f.console, req).await.is_client_error());
    }
    let csrf = csrf_for(&page, &action);
    let vote = || {
        post(
            &action,
            true,
            true,
            &format!("csrf={csrf}&mode=once&by={SECOND}"),
        )
    };
    assert_eq!(status(&f.console, vote()).await, StatusCode::SEE_OTHER);
    assert_eq!(status(&f.console, vote()).await, StatusCode::FORBIDDEN);
    assert!(
        f.console
            .approve(id, "A@EXAMPLE.COM", ApproveMode::Once)
            .is_err()
    );
    let page = text(send(&f.console, as_actor(get(&path), SECOND)).await).await;
    assert!(page.contains("1 of 2"));
    assert!(matches!(
        hold.rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(
        f.console.windows().is_empty()
            && f.console.session(&f.id).expect("session").grants.is_empty()
    );
    f.console.deny(id, SECOND).expect("deny");
    assert!(hold.rx.try_recv().expect("decision").is_none());
    assert!(f.console.approve(id, SECOND, ApproveMode::Once).is_err());
    assert_eq!(
        status(&f.console, as_actor(get(&path), OUTSIDE)).await,
        StatusCode::NOT_FOUND
    );
    let log = audit(&f);
    assert_eq!(events(&log, "approval_vote")[0]["by"], EMAIL);
    assert_eq!(events(&log, "deny")[0]["by"], SECOND);
    assert!(events(&log, "approve").is_empty());

    // The same list also applies to a one-person service in this vault.
    let mut ordinary = held(start_on(&f, OTHER, "GET", "/"));
    assert!(
        f.console
            .approve(&ordinary.approval_id, OUTSIDE, ApproveMode::Once)
            .is_err()
    );
    f.console
        .approve(&ordinary.approval_id, SECOND, ApproveMode::Once)
        .expect("approve");
    assert!(ordinary.rx.try_recv().expect("decision").is_some());
}

#[test]
fn only_a_vault_approver_can_extend_or_revive_a_restricted_session() {
    let f = fixture(&protected().to_string());
    assert!(f.console.set_hours(&f.id, OUTSIDE, 3).is_err());
    lock(&f.console.inner)
        .sessions
        .update(&f.id, |s| {
            s.ends_unix = 1;
            Ok(())
        })
        .expect("expire");
    for actor in [OUTSIDE, "uid:0"] {
        assert!(f.console.set_hours(&f.id, actor, 1).is_err());
        assert!(!f.console.session(&f.id).expect("session").open);
    }
    f.console
        .set_hours(&f.id, SECOND, 1)
        .expect("vault approver");
    assert!(f.console.session(&f.id).expect("session").open);
}

#[test]
fn two_votes_are_atomic_and_neither_allow_nor_always_can_skip_them() {
    let mut config = protected();
    config["vaults"][0]["services"][0]["rules"] =
        json!([{"name":"allow","path":"/v1/*","action":"allow"}]);
    let f = fixture(&config.to_string());
    f.console
        .grant(&f.id, EMAIL, "up", None, Permission::Always)
        .expect("grant");
    let Ok(report) = f
        .console
        .check_call(&f.token, "/.boopie/v1/check", "GET", HOST, "/v1/a")
    else {
        panic!()
    };
    assert_eq!(report.outcome, Outcome::Approval);
    assert_eq!(report.reason, "two_person");
    let Ok(session) = f.console.session_report(&f.token, "/.boopie/v1/session") else {
        panic!()
    };
    assert!(
        session
            .services
            .iter()
            .find(|s| s.name == "up")
            .expect("service")
            .tools
            .iter()
            .all(|t| t.permission == Permission::Approval)
    );
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    std::thread::scope(|scope| {
        let console = &f.console;
        let votes = [EMAIL, SECOND, EMAIL, SECOND]
            .map(|by| scope.spawn(move || console.approve(id, by, ApproveMode::Once)));
        assert_eq!(
            votes
                .into_iter()
                .map(|v| v.join().expect("voter"))
                .filter(Result::is_ok)
                .count(),
            2
        );
    });
    let proof = hold.rx.try_recv().expect("decision").expect("approved");
    assert!(f.console.release_request(id, proof).is_ok());
    let log = audit(&f);
    let rows: Vec<_> = log.iter().filter(|row| row["id"] == *id).collect();
    assert_eq!(
        rows.iter()
            .map(|r| r["event"].as_str().expect("event"))
            .collect::<Vec<_>>(),
        [
            "approval_request",
            "approval_vote",
            "approval_vote",
            "approve",
            "proxy_forward"
        ]
    );
    assert_eq!(rows[1]["count"], 1);
    assert_eq!(rows[2]["count"], 2);
    assert_ne!(rows[1]["by"], rows[2]["by"]);
    for vote in &rows[1..3] {
        assert_eq!(vote["required"], 2);
        assert_eq!(vote["mode"], "once");
    }
    held(start(&f, "GET", "/v1/a"));
    f.console
        .grant(&f.id, EMAIL, "up", None, Permission::Never)
        .expect("deny grant");
    assert!(matches!(start(&f, "GET", "/v1/a"), Start::Stop(_)));
}

#[test]
fn without_a_list_only_gate_voters_count_and_regranting_cancels_a_partial_vote() {
    let mut config = protected();
    config["vaults"][0]
        .as_object_mut()
        .expect("vault")
        .remove("approvers");
    let f = fixture(&config.to_string());
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    assert!(f.console.approvals().is_empty());
    assert!(f.console.approve(id, "uid:0", ApproveMode::Once).is_err());
    f.console
        .approve(id, OUTSIDE, ApproveMode::Once)
        .expect("first vote");
    f.console
        .grant(&f.id, EMAIL, "up", None, Permission::Never)
        .expect("withdraw");
    f.console
        .revoke_grant(&f.id, EMAIL, "up", None)
        .expect("restore");
    assert!(hold.rx.try_recv().expect("cancelled").is_none());
    assert!(f.console.approve(id, EMAIL, ApproveMode::Once).is_err());
    assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Cancelled);
    terminal(&audit(&f), id, "approval_cancelled", "grant_changed");
    let fresh = held(start(&f, "GET", "/v1/a"));
    assert_eq!(
        approval(&f, &fresh.approval_id, EMAIL).quorum_votes,
        Some(0)
    );
    f.console.deny(&fresh.approval_id, EMAIL).expect("deny");
}

#[test]
fn audit_failure_and_timeout_do_not_complete_a_vote() {
    let config = protected();
    let f = fixture(&config.to_string());
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    f.console.audit.fail_next_append(5);
    assert!(f.console.approve(id, EMAIL, ApproveMode::Once).is_err());
    assert_eq!(approval(&f, id, EMAIL).quorum_votes, Some(0));
    f.console
        .approve(id, EMAIL, ApproveMode::Once)
        .expect("vote");
    f.console.audit.fail_next_append(5);
    assert!(f.console.approve(id, SECOND, ApproveMode::Once).is_err());
    assert!(matches!(
        hold.rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    lock(&f.console.inner)
        .pending
        .get_mut(id)
        .expect("pending")
        .deadline = Instant::now();
    assert!(f.console.approve(id, SECOND, ApproveMode::Once).is_err());
    assert!(hold.rx.try_recv().is_err());

    assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::TimedOut);
}

#[tokio::test]
async fn reload_cancels_once_and_never_shows_old_details_to_a_new_audience() {
    let config = protected();
    let f = fixture(&config.to_string());
    let mut waiting = held(f.console.start_request(
        &f.token,
        "GET",
        HOST,
        "/v1/private",
        "private-query",
        b"private-body",
    ));
    f.console
        .approve(&waiting.approval_id, EMAIL, ApproveMode::Once)
        .expect("first vote");
    let mut ready = held(start(&f, "GET", "/v1/c"));
    for by in [EMAIL, SECOND] {
        f.console
            .approve(&ready.approval_id, by, ApproveMode::Once)
            .expect("vote");
    }
    let proof = ready.rx.try_recv().expect("decision").expect("approved");
    std::fs::write(&f.config_path, config.to_string().replace(EMAIL, OUTSIDE)).expect("config");
    f.console.reload("test").expect("reload");
    assert!(
        f.console
            .approve(&waiting.approval_id, SECOND, ApproveMode::Once)
            .is_err()
    );
    assert!(waiting.rx.try_recv().expect("reload denial").is_none());
    let Err(stop) = f.console.release_request(&ready.approval_id, proof) else {
        panic!("stale proof accepted")
    };
    assert_eq!(stop.status, 403);
    let log = audit(&f);
    terminal(
        &log,
        &waiting.approval_id,
        "approval_cancelled",
        "config_changed",
    );
    terminal(
        &log,
        &ready.approval_id,
        "proxy_deny",
        "approval_superseded",
    );
    assert_eq!(events(&log, "proxy_deny")[0]["approved"], true);
    assert_eq!(events(&log, "approve").len(), 1);
    assert_eq!(f.console.metrics.denied.get(), 1);
    assert_eq!(f.console.metrics.approved.get(), 1);
    assert_eq!(f.console.metrics.timed_out.get(), 0);
    for id in [&waiting.approval_id, &ready.approval_id] {
        let path = format!("/approvals/{id}");
        for actor in [EMAIL, OUTSIDE] {
            assert_eq!(
                status(&f.console, as_actor(get(&path), actor)).await,
                StatusCode::NOT_FOUND
            );
        }
        let view = approval(&f, id, SECOND);
        assert_eq!(view.state, ApprovalState::Cancelled);
        assert!(view.query.is_empty() && view.path.is_empty() && view.by.is_empty());
        assert!(view.session_id.is_empty() && view.body_sha256.is_empty());
        let page = text(send(&f.console, as_actor(get(&path), SECOND)).await).await;
        assert!(page.contains("Approval cancelled"));
        for hidden in ["private", HOST, "Timed out", "csrf", &f.token, &f.id, EMAIL] {
            assert!(!page.contains(hidden));
        }
    }
}

#[test]
fn adding_a_list_retires_windows_and_grants_and_restart_loses_partial_votes() {
    let f = fixture(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes: 1 })
        .expect("window");
    f.console
        .grant(&f.id, EMAIL, "other", None, Permission::Always)
        .expect("grant");
    let mut config = protected();
    config["vaults"][0]["services"][0]["two_person"] = json!(false);
    std::fs::write(&f.config_path, config.to_string()).expect("config");
    assert_eq!(f.console.reload("test").expect("reload").windows_closed, 1);
    assert!(f.console.session(&f.id).expect("session").grants.is_empty());
    std::fs::write(&f.config_path, protected().to_string()).expect("config");
    f.console.reload("test").expect("reload");
    let partial = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(&partial.approval_id, EMAIL, ApproveMode::Once)
        .expect("first vote");
    drop(f.console);
    let again = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(again.approvals_for(SECOND).is_empty());
    assert!(
        again
            .approve(&partial.approval_id, SECOND, ApproveMode::Once)
            .is_err()
    );
}
