mod recovery;

use super::*;
use crate::admin_api::SwitchAction::{Off, On, Status};
use crate::push::Recorder;

#[tokio::test]
async fn overview_and_operator_share_one_revision_and_never_restore_old_access() {
    let mut f = fixture(FULL);
    let push = Arc::new(Recorder::default());
    Arc::get_mut(&mut f.console).expect("single owner").notifier = Some(push.clone());
    let c = &f.console;
    let first = held(start(&f, "GET", "/v1/a"));
    c.approve(
        &first.approval_id,
        EMAIL,
        ApproveMode::Window { minutes: 5 },
    )
    .expect("window");
    let forward = forwarded(start(&f, "GET", "/v1/b"));
    let mut parked = held(start(&f, "POST", "/v1/a"));
    let unseen = c
        .create_session("other", EMAIL, "lab", &["up".into()], 1)
        .expect("unseen");
    lock(&c.inner)
        .sessions
        .update(&unseen, |s| {
            s.ends_unix = 1;
            Ok(())
        })
        .expect("expire");
    push.take();
    let route = "/kill-switch";
    let page = text(send(c, get("/")).await).await;
    assert!(page.contains("console only"));
    let body = format!("csrf={}&revision=0&action=on", csrf_for(&page, route));
    for (approver, origin) in [(false, true), (true, false)] {
        assert_eq!(
            status(c, post(route, approver, origin, &body)).await,
            StatusCode::FORBIDDEN
        );
    }
    let mut cross = post(route, true, true, &body);
    cross
        .headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().expect("header"));
    assert_eq!(status(c, cross).await, StatusCode::FORBIDDEN);
    assert_eq!(
        status(c, post(route, true, true, &body)).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        status(c, post(route, true, true, &body)).await,
        StatusCode::FORBIDDEN
    );
    assert!(matches!(parked.rx.try_recv(), Ok(None)));
    assert!(
        c.approve(&parked.approval_id, EMAIL, ApproveMode::Once)
            .is_err()
    );
    assert!(c.take_reveal(&unseen, EMAIL).is_none());
    assert!(c.windows().is_empty());
    assert!(c.sessions().0.is_empty());
    assert!(c.sessions().1.iter().all(|s| s.stopped));
    assert!(
        c.create_session("new", EMAIL, "lab", &["up".into()], 1)
            .is_err()
    );
    c.reload(EMAIL).expect("reload does not resume");
    let paused = text(send(c, get("/")).await).await;
    assert!(paused.contains("Releases paused"));
    assert!(!paused.contains(r#"action="/kill-switch""#));
    let resume = format!(
        "csrf={}&revision=1&action=off",
        c.issue_csrf("kill-switch:off:1", EMAIL)
    );
    let cli = |action| admin_socket::dispatch(c, Request::KillSwitch { action }, "uid:0");
    assert_eq!(cli(On).await.result.expect("already paused")["revision"], 1);
    assert_eq!(cli(Off).await.result.expect("resume")["revision"], 2);
    assert_eq!(
        cli(Off).await.result.expect("already running")["revision"],
        2
    );
    assert!(!c.fence(&forward, "GET", "/v1/b"));
    assert!(matches!(start(&f, "GET", "/v1/a"), Start::Stop(_)));
    assert!(c.set_hours(&unseen, EMAIL, 1).is_err());
    assert!(c.take_reveal(&unseen, EMAIL).is_none());
    assert!(c.kill_switch(On, Some(0), EMAIL).await.is_err());
    assert!(cli(On).await.ok);
    assert_eq!(
        status(c, post(route, true, true, &resume)).await,
        StatusCode::FORBIDDEN
    );
    assert!(c.kill_switch(Off, Some(1), EMAIL).await.is_err());
    assert!(
        c.kill_switch(Status, None, EMAIL)
            .await
            .expect("status")
            .paused
    );
    let pushes = push.take();
    assert_eq!(pushes.len(), 3);
    let log = audit(&f);
    let transitions = events(&log, "kill_switch");
    assert_eq!(transitions.len(), 3);
    assert_eq!(transitions[0]["sessions"], 2);
    assert_eq!(transitions[0]["windows"], 1);
    assert_eq!(transitions[0]["waiting"], 1);
    for surface in [
        page,
        paused,
        format!("{pushes:?}"),
        format!("{log:?}"),
        format!("{:?}", cli(Status).await),
    ] {
        for value in [&f.token[..], "up-value", "other-value"] {
            assert!(!surface.contains(value));
        }
    }
}

#[tokio::test]
async fn even_a_valid_gate_identity_and_resume_csrf_cannot_reopen_releases() {
    let f = fixture(FULL);
    let c = &f.console;
    c.kill_switch(On, None, EMAIL).await.expect("pause");
    let page = text(send(c, get("/")).await).await;
    assert!(page.contains("Releases paused") && page.contains("operator socket"));
    assert!(!page.contains(r#"action="/kill-switch""#));
    let csrf = c.issue_csrf("kill-switch:off:1", EMAIL);
    let body = format!("csrf={csrf}&revision=1&action=off");
    assert_eq!(
        status(c, post("/kill-switch", true, true, &body)).await,
        StatusCode::FORBIDDEN
    );
    assert!(c.switch_status().expect("status").paused);
    assert!(
        admin_socket::dispatch(c, Request::KillSwitch { action: Off }, "uid:0")
            .await
            .ok
    );
    assert!(!c.switch_status().expect("status").paused);
    assert!(c.session(&f.id).expect("ended").stopped);
}

#[tokio::test]
async fn failed_canary_withdrawal_latches_locally_until_operator_recovery() {
    use crate::canary::{Canary, Hit};
    let f = fixture(FULL);
    let shared = temp_dir("canary-failure");
    let mut opts = OpenOpts::new(ORIGIN, "proxy");
    opts.control_directory = Some(shared.clone());
    opts.notifier = Some(Arc::new(Recorder::default()));
    let fail: crate::canary::Activate = Arc::new(|| Err("write failed".into()));
    opts.activate = Some(fail.clone());
    let c = Console::open(
        TrustConfig::load(&f.config_path).expect("config"),
        &temp_dir("canary-console"),
        &f.creds,
        opts,
    )
    .expect("console");
    let mut settings = crate::config::Settings::new(ORIGIN);
    settings.control_directory = Some(shared);
    let b = crate::broker::tests::fixture_with(temp_dir("canary-broker"), settings).broker;
    let (id, token) = c
        .create_session_with_token("agent", EMAIL, "lab", &["up".into()], 1)
        .expect("session");
    c.grant(&id, EMAIL, "up", Some("read".into()), Permission::Always)
        .expect("grant");
    let forward = forwarded(c.start_request(&token, "GET", HOST, "/v1/a", "", b""));
    c.canaries.as_ref().expect("notifier").fire(
        Canary::Kill,
        Hit::Service {
            session: &id,
            service: "trap",
        },
    );
    assert!(!c.fence(&forward, "GET", "/v1/a"));
    assert!(matches!(
        c.start_request(&token, "GET", HOST, "/v1/a", "", b""),
        Start::Stop(_)
    ));
    assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
    // The shared file never changed: the peer has to fail closed locally too.
    assert!(b.release_unless_psk_denied("mac", &mut || {}));
    b.canary_response(Some(fail)).fire(
        Canary::Kill,
        Hit::Grant {
            identity: "ci",
            secret: "TRAP",
        },
    );
    assert!(!b.release_unless_psk_denied("mac", &mut || panic!("released")));
    assert!(!b.new_session());
    c.kill_switch(On, None, EMAIL)
        .await
        .expect("complete pause");
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    assert!(b.new_session());
    assert!(
        c.create_session("new", EMAIL, "lab", &["up".into()], 1)
            .is_ok()
    );
}

#[tokio::test]
async fn either_canary_closes_admission_in_both_processes_before_cleanup() {
    use crate::canary::{Canary, Hit};
    for broker_hit in [false, true] {
        let f = fixture(FULL);
        let shared = temp_dir("canary-control");
        let mut opts = OpenOpts::new(ORIGIN, "proxy");
        opts.control_directory = Some(shared.clone());
        opts.notifier = Some(Arc::new(Recorder::default()));
        let c = Console::open(
            TrustConfig::load(&f.config_path).expect("config"),
            &temp_dir("canary-console"),
            &f.creds,
            opts,
        )
        .expect("console");
        let mut settings = crate::config::Settings::new(ORIGIN);
        settings.control_directory = Some(shared);
        let b = crate::broker::tests::fixture_with(temp_dir("canary-broker"), settings).broker;
        let start = || c.create_session("agent", EMAIL, "lab", &["up".into()], 1);
        let id = start().expect("session");
        assert!(b.release_unless_psk_denied("mac", &mut || {}));
        if broker_hit {
            b.canary_response(None).fire(
                Canary::Kill,
                Hit::Grant {
                    identity: "ci",
                    secret: "TRAP",
                },
            );
        } else {
            c.canaries.as_ref().expect("notifier").fire(
                Canary::Kill,
                Hit::Service {
                    session: &id,
                    service: "trap",
                },
            );
        }
        assert!(start().is_err());
        assert!(!b.release_unless_psk_denied("mac", &mut || panic!("released")));
        assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
        c.reconcile_pause().await;
        assert!(c.switch_status().expect("paused").paused);
        assert!(c.session(&id).expect("old").stopped);
        c.kill_switch(Off, None, EMAIL).await.expect("resume");
        assert!(start().is_ok());
    }
}

#[tokio::test]
async fn a_shared_switch_rejects_unbinding_and_catches_up_an_offline_console() {
    let f = fixture(FULL);
    let shared = temp_dir("shared-control");
    let local = temp_dir("primary-state");
    let other = temp_dir("recovery-state");
    let connect = |state: &Path| {
        let mut opts = OpenOpts::new(ORIGIN, "proxy");
        opts.control_directory = Some(shared.clone());
        Console::open(
            TrustConfig::load(&f.config_path).expect("config"),
            state,
            &f.creds,
            opts,
        )
    };
    let c = connect(&local).expect("first");
    let id = c
        .create_session("old", EMAIL, "lab", &["up".into()], 1)
        .expect("session");
    assert!(connect(&other).is_err(), "only one writer");
    drop(c);
    assert!(
        open(&local, &f.creds, &f.config_path).is_err(),
        "missing setting"
    );
    let c = connect(&other).expect("replacement");
    c.kill_switch(On, None, EMAIL).await.expect("pause");
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    drop(c);
    let c = connect(&local).expect("original");
    assert!(c.session(&id).expect("old").stopped);
    assert!(c.set_hours(&id, EMAIL, 1).is_err());
    let broker = temp_dir("broker-state");
    let control = crate::kill_switch::Control::broker(&broker, Some(&shared))
        .expect("attach")
        .expect("control");
    assert!(crate::kill_switch::Control::broker(&broker, None).is_err());
    std::fs::remove_file(shared.join("kill-switch.json")).expect("remove");
    assert!(control.read().is_err());
    assert!(
        c.create_session("new", EMAIL, "lab", &["up".into()], 1)
            .is_err()
    );
    drop(c);
    assert!(connect(&local).is_err());
    assert!(connect(&temp_dir("new-state")).is_err());
}

#[tokio::test]
async fn interrupted_cleanup_is_retried_before_startup_and_resume_requires_audit() {
    let f = fixture(FULL);
    let blocked = f.state.join("sessions.tmp");
    std::fs::create_dir(&blocked).expect("block writes");
    assert!(f.console.kill_switch(On, None, EMAIL).await.is_err());
    assert!(f.console.kill_switch(Off, None, EMAIL).await.is_err());
    assert!(matches!(start(&f, "GET", "/v1/a"), Start::Stop(_)));
    drop(f.console);
    assert!(open(&f.state, &f.creds, &f.config_path).is_err());
    std::fs::remove_dir(blocked).expect("unblock");
    let c = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(c.session(&f.id).expect("session").stopped);
    assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
    c.kill_switch(On, None, EMAIL).await.expect("recover");
    c.audit.fail_next_append(5);
    assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
    assert!(
        c.kill_switch(Status, None, EMAIL)
            .await
            .expect("status")
            .paused
    );
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    let (id, token) = c
        .create_session_with_token("new", EMAIL, "lab", &["up".into()], 1)
        .expect("fresh");
    drop(c);
    let c = open(&f.state, &f.creds, &f.config_path).expect("restart running");
    assert!(c.session(&id).expect("new session").open);
    held(c.start_request(&token, "GET", HOST, "/v1/a", "", b""));
    assert!(c.set_hours(&f.id, EMAIL, 1).is_err());
}

#[tokio::test]
async fn a_failed_pause_latches_locally_and_damaged_or_missing_state_never_means_off() {
    let f = fixture(FULL);
    let blocker = f.state.join(".kill-switch.json.tmp");
    std::fs::create_dir(&blocker).expect("block writes");
    assert!(f.console.kill_switch(On, None, EMAIL).await.is_err());
    assert!(f.console.kill_switch(Off, None, EMAIL).await.is_err());
    assert!(
        f.console
            .create_session("new", EMAIL, "lab", &["up".into()], 1)
            .is_err()
    );
    std::fs::remove_dir(blocker).expect("repair");
    f.console.kill_switch(On, None, EMAIL).await.expect("retry");
    let path = f.state.join("kill-switch.json");
    write_private(&path, f.token.as_bytes());
    let error = f
        .console
        .kill_switch(Off, None, EMAIL)
        .await
        .expect_err("corrupt");
    assert!(!error.message().contains(&f.token));
    drop(f.console);
    assert!(open(&f.state, &f.creds, &f.config_path).is_err());
    std::fs::remove_file(path).expect("remove");
    assert!(open(&f.state, &f.creds, &f.config_path).is_err());
}
