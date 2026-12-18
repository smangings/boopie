use super::*;
use crate::passkey::tests::{Phone, body, install};
use base64::Engine;
use sha2::Digest;

fn marked(quorum: bool) -> String {
    let mut config = protected();
    let service = &mut config["vaults"][0]["services"][0];
    service["two_person"] = json!(quorum);
    service["step_up"] = json!(true);
    service["rules"] = json!([{"name":"allow","path":"/v1/*","action":"allow"}]);
    config.to_string()
}

fn enrolled(quorum: bool) -> (Fix, [Phone; 2]) {
    let mut f = fixture(&marked(quorum));
    drop(f.console);
    let phones = install(&f.state, ORIGIN, [EMAIL, SECOND]);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    (f, phones)
}

#[test]
fn adding_step_up_retires_windows_and_unverified_prompts_but_preserves_denials() {
    let f = fixture(FULL);
    let window = held(start(&f, "GET", "/v1/a"));
    f.console
        .approve(
            &window.approval_id,
            EMAIL,
            ApproveMode::Window { minutes: 1 },
        )
        .expect("window");
    let mut waiting = held(start(&f, "POST", "/v1/b"));
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["services"][0]["step_up"] = json!(true);
    std::fs::write(&f.config_path, config.to_string()).expect("config");
    assert_eq!(f.console.reload("test").expect("reload").windows_closed, 1);
    assert!(waiting.rx.try_recv().expect("cancelled").is_none());
    let mut fresh = held(start(&f, "GET", "/v1/a"));
    assert!(
        f.console
            .approve(&fresh.approval_id, EMAIL, ApproveMode::Once)
            .is_err()
    );
    f.console
        .grant(&f.id, EMAIL, "up", None, Permission::Never)
        .expect("grant");
    assert!(fresh.rx.try_recv().expect("cancelled").is_none());
    assert_denied_even_with_approval(&f, "GET", HOST, "/v1/a");
}

#[tokio::test]
async fn passkey_enrollment_is_gated_and_never_installs_its_own_key() {
    let (f, _) = enrolled(false);
    let path = "/passkeys";
    let mut phone = Phone::new(ORIGIN);
    let html = text(send(&f.console, get(path)).await).await;
    let form = phone.register(&html);
    let trust = f.state.join("passkeys/trusted.json");
    let before = std::fs::read(&trust).expect("keys");
    for req in [
        post(path, false, true, &form),
        post(path, true, false, &form),
        post(path, true, true, "csrf=bad&assertion=bad"),
    ] {
        assert_eq!(status(&f.console, req).await, StatusCode::FORBIDDEN);
    }
    let submit = || post(path, true, true, &form);
    let response = send(&f.console, submit()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(text(response).await.contains("Not trusted yet"));
    assert_eq!(status(&f.console, submit()).await, StatusCode::FORBIDDEN);
    assert_eq!(before, std::fs::read(trust).expect("unchanged"));
}

#[tokio::test]
async fn passkey_quorum_requires_distinct_verified_votes_even_with_allow_and_grant() {
    let (mut f, [mut first, mut second]) = enrolled(true);
    let pushes = Arc::new(crate::push::Recorder::default());
    Arc::get_mut(&mut f.console).expect("only owner").notifier = Some(pushes.clone());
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
    assert_eq!(report.reason, "step_up");
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    let path = format!("/approvals/{id}");
    let action = format!("{path}/approve");
    let submit = |form: &str| post(&action, true, true, form);
    let response = send(&f.console, get(&path)).await;
    let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("CSP");
    let hash = base64::engine::general_purpose::STANDARD
        .encode(sha2::Sha256::digest(crate::passkey::SCRIPT));
    assert!(policy.ends_with(&format!("script-src 'sha256-{hash}'")));
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let html = text(response).await;
    assert!(html.contains("Verify and approve once") && html.contains("0 of 2"));
    assert!(!html.contains("Approve for") && !html.contains("remember"));
    assert!(f.console.approve(id, EMAIL, ApproveMode::Once).is_err());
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
    for mode in ["once", "remember", "window&minutes=5"] {
        let token = f.console.issue_csrf(&format!("approval:{id}"), EMAIL);
        assert!(
            status(&f.console, submit(&format!("csrf={token}&mode={mode}")))
                .await
                .is_client_error()
        );
    }
    let assertion = first.sign(&html);
    let signature =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&assertion.response.signature);
    let form = body(&csrf_for(&html, &action), &assertion);
    for req in [
        post(&action, true, false, &form),
        submit(&body("wrong", &assertion)),
    ] {
        assert_eq!(status(&f.console, req).await, StatusCode::FORBIDDEN);
    }
    let (a, b) = tokio::join!(
        status(&f.console, submit(&form)),
        status(&f.console, submit(&form))
    );
    assert_eq!(
        [a, b]
            .iter()
            .filter(|&&s| s == StatusCode::SEE_OTHER)
            .count(),
        1
    );
    let again = text(send(&f.console, get(&path)).await).await;
    let replay = send(
        &f.console,
        submit(&body(&csrf_for(&again, &action), &assertion)),
    )
    .await;
    assert!(replay.status().is_client_error());
    let error = text(replay).await;
    let again = text(send(&f.console, get(&path)).await).await;
    assert!(
        status(&f.console, submit(&first.vote(&again)))
            .await
            .is_client_error()
    );
    let next = text(send(&f.console, as_actor(get(&path), SECOND)).await).await;
    assert!(next.contains("1 of 2"));
    assert!(hold.rx.try_recv().is_err());
    assert_eq!(
        status(&f.console, as_actor(submit(&second.vote(&next)), SECOND)).await,
        StatusCode::SEE_OTHER
    );
    let proof = hold.rx.try_recv().expect("decision").expect("approved");
    assert!(f.console.release_request(id, proof).is_ok());
    let log = audit(&f);
    assert_eq!(events(&log, "approval_vote").len(), 2);
    let sent = pushes.take();
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].body.contains("/v1/a"));
    let shown = format!("{error}{next}{log:?}{sent:?}");
    assert!(!shown.contains(&csrf_for(&html, &action)));
    for marker in [&f.token, &signature, "up-value"] {
        assert!(!shown.contains(marker) && !html.contains(marker));
    }
}

#[tokio::test]
async fn ending_or_reviving_a_session_invalidates_its_passkey_challenge() {
    for revive in [false, true] {
        let (f, [mut phone, _]) = enrolled(false);
        let mut hold = held(start(&f, "GET", "/v1/b"));
        let path = format!("/approvals/{}", hold.approval_id);
        let vote = phone.vote(&text(send(&f.console, get(&path)).await).await);
        if revive {
            lock(&f.console.inner)
                .sessions
                .update(&f.id, |s| {
                    s.ends_unix = 1;
                    Ok(())
                })
                .expect("expire");
            f.console.set_hours(&f.id, EMAIL, 1).expect("reopen");
        } else {
            f.console.stop_session(&f.id, EMAIL).expect("end");
        }
        assert!(
            status(
                &f.console,
                post(&format!("{path}/approve"), true, true, &vote)
            )
            .await
            .is_client_error()
        );
        assert!(hold.rx.try_recv().expect("cancelled").is_none());
    }
}

#[tokio::test]
async fn passkey_denial_needs_no_key_and_a_stale_or_unaudited_vote_never_releases() {
    let f = fixture(&marked(false));
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let path = format!("/approvals/{}", hold.approval_id);
    let html = text(send(&f.console, get(&path)).await).await;
    assert!(!html.contains("/approve\"") && !html.contains("<script>"));
    let deny = format!("{path}/deny");
    let token = csrf_for(&html, &deny);
    assert_eq!(
        status(
            &f.console,
            post(&deny, true, true, &format!("csrf={token}"))
        )
        .await,
        StatusCode::SEE_OTHER
    );
    assert!(hold.rx.try_recv().expect("denied").is_none());
    let (f, [mut phone, _]) = enrolled(false);
    let mut hold = held(start(&f, "GET", "/v1/b"));
    let path = format!("/approvals/{}", hold.approval_id);
    let action = format!("{path}/approve");
    let vote = phone.vote(&text(send(&f.console, get(&path)).await).await);
    f.console.audit.fail_next_append(5);
    assert!(
        status(&f.console, post(&action, true, true, &vote))
            .await
            .is_server_error()
    );
    assert!(hold.rx.try_recv().is_err());
    let vote = phone.vote(&text(send(&f.console, get(&path)).await).await);
    std::fs::write(&f.config_path, FULL).expect("config");
    f.console.reload("test").expect("reload");
    assert!(
        status(&f.console, post(&action, true, true, &vote))
            .await
            .is_client_error()
    );
    assert!(hold.rx.try_recv().expect("cancelled").is_none());
    let response = send(&f.console, get("/")).await;
    assert!(
        !response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .expect("CSP")
            .contains("script-src")
    );
}
