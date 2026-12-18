use super::*;
use crate::broker::tests::fixture_with;
use crate::config::Settings;
use std::fs;

#[tokio::test]
async fn failed_pause_audit_requires_explicit_recovery_even_after_restart() {
    let f = fixture(FULL);
    f.console.audit.fail_next_append(5);
    assert!(f.console.kill_switch(On, None, EMAIL).await.is_err());
    assert!(f.console.kill_switch(Off, None, EMAIL).await.is_err());
    drop(f.console);
    let c = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
    let recovered = c.kill_switch(On, None, EMAIL).await.expect("recovery");
    assert!(recovered.paused);
    assert_eq!(recovered.revision, 1);
    let log = fs::read_to_string(f.state.join("audit.log")).expect("log");
    assert!(log.contains(r#""outcome":"recovered""#));
    assert!(!log.contains(&f.token));
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    assert!(c.session(&f.id).expect("session").stopped);
}

#[tokio::test]
async fn page_only_retry_after_failed_pause_and_restart() {
    let f = fixture(FULL);
    let blocker = f.state.join(".kill-switch.json.tmp");
    fs::create_dir(&blocker).expect("block state write");
    let route = "/kill-switch";
    let page = text(send(&f.console, get("/")).await).await;
    let form = format!("csrf={}&action=on&revision=0", csrf_for(&page, route));
    let response = send(&f.console, post(route, true, true, &form)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error = text(response).await;
    assert!(error.contains("isolate the broker"));
    let page = text(send(&f.console, get("/")).await).await;
    assert!(page.contains("Retry pause") && !page.contains("Resume without"));
    let stale = format!("csrf={}&action=on&revision=1", csrf_for(&page, route));
    drop(f.console);
    let c = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(
        c.create_session("test", EMAIL, "lab", &["up".into()], 1)
            .is_err()
    );
    let page = text(send(&c, get("/")).await).await;
    assert!(page.contains("Retry pause") && !page.contains("Resume without"));
    assert!(page.contains("Protection unconfirmed"));
    for surface in [&page, &error] {
        assert!(!surface.contains(&f.token) && !surface.contains("up-value"));
    }
    fs::remove_dir(blocker).expect("repair");
    assert_eq!(
        status(&c, post(route, true, true, &stale)).await,
        StatusCode::FORBIDDEN
    );
    let retry = format!("csrf={}&action=on&revision=1", csrf_for(&page, route));
    assert_eq!(
        status(&c, post(route, true, true, &retry)).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        status(&c, post(route, true, true, &retry)).await,
        StatusCode::FORBIDDEN
    );
    let page = text(send(&c, get("/")).await).await;
    assert!(page.contains("operator socket") && !page.contains("Retry pause"));
    assert!(c.switch_status().expect("confirmed").paused);
}

#[tokio::test]
async fn every_interrupted_resume_denies_live_and_restarted_brokers_until_recovered() {
    let f = fixture(FULL);
    for fault in ["state sync", "stage", "final sync", "commit"] {
        let control = temp_dir("control");
        let local = temp_dir("console");
        let broker_state = temp_dir("broker");
        let console = || {
            let mut opts = OpenOpts::new(ORIGIN, "proxy");
            opts.control_directory = Some(control.clone());
            Console::open(
                TrustConfig::load(&f.config_path).expect("config"),
                &local,
                &f.creds,
                opts,
            )
            .expect("console")
        };
        let broker = || {
            let mut settings = Settings::new(ORIGIN);
            settings.control_directory = Some(control.clone());
            fixture_with(broker_state.clone(), settings).broker
        };
        let c = console();
        let b = broker();
        let allowed = |b: &crate::broker::Broker| b.release_unless_psk_denied("agent", &mut || {});
        assert!(b.new_session() && allowed(&b));
        c.kill_switch(On, None, EMAIL).await.expect("pause");
        *lock(&c.control.fail_resume_at) = Some(fault);
        assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
        // The new running state really was renamed. There is no rollback to
        // rely on; even a permanently blocked state rewrite must be safe.
        let raw: Value =
            serde_json::from_slice(&fs::read(control.join("kill-switch.json")).expect("raw"))
                .expect("state");
        assert_eq!(raw["revision"], 2);
        assert_eq!(raw["paused"], false);
        let blocker = control.join(".kill-switch.json.tmp");
        fs::create_dir(&blocker).expect("prevent rollback");
        assert!(!allowed(&b) && !b.new_session() && !allowed(&b));
        assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
        drop(c);
        drop(b);
        let b = broker();
        assert!(!b.new_session() && !allowed(&b));
        let c = console();
        assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
        assert!(
            c.create_session("test", EMAIL, "lab", &["up".into()], 1)
                .is_err()
        );
        assert!(!b.new_session() && !allowed(&b));
        fs::remove_dir(blocker).expect("repair");
        assert_eq!(
            c.kill_switch(On, None, EMAIL)
                .await
                .expect("repair pause")
                .revision,
            3
        );
        assert!(!b.new_session());
        assert_eq!(
            c.kill_switch(Off, None, EMAIL)
                .await
                .expect("explicit resume")
                .revision,
            4
        );
        assert!(b.new_session() && allowed(&b));
    }
}

#[tokio::test]
async fn missing_stale_torn_and_foreign_receipts_never_authorize_a_running_revision() {
    let f = fixture(FULL);
    let path = f.state.join("kill-switch.commit");
    let stale = fs::read(&path).expect("original");
    let foreign = fs::read(fixture(FULL).state.join("kill-switch.commit")).expect("foreign");
    let c = &f.console;
    for bad in [Some(foreign), Some(stale), None, Some(b"{".to_vec())] {
        match bad {
            Some(bytes) => write_private(&path, &bytes),
            None => fs::remove_file(&path).expect("remove"),
        }
        assert!(
            c.create_session("test", EMAIL, "lab", &["up".into()], 1)
                .is_err()
        );
        assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
        c.kill_switch(On, None, EMAIL).await.expect("recover");
        c.kill_switch(Off, None, EMAIL).await.expect("resume");
    }
}

#[tokio::test(start_paused = true)]
async fn dispatch_timeout_latches_and_cancellation_drops_the_registration() {
    let f = fixture(FULL);
    let c = &f.console;
    c.grant(&f.id, EMAIL, "up", Some("read".into()), Permission::Always)
        .expect("grant");
    let forward = forwarded(start(&f, "GET", "/v1/a"));
    let permit = c
        .dispatch_permit(&forward, "GET", "/v1/a")
        .expect("registered");
    let stalled = tokio::spawn(async move {
        let _permit = permit;
        std::future::pending::<()>().await;
    });
    let pause = c.kill_switch(On, None, EMAIL);
    tokio::pin!(pause);
    tokio::select! {
        biased;
        _ = &mut pause => panic!("premature pause"),
        _ = tokio::task::yield_now() => {}
    }
    assert!(!c.fence(&forward, "GET", "/v1/a"));
    assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(pause.await.is_err());
    assert!(c.kill_switch(Off, None, EMAIL).await.is_err());
    stalled.abort();
    assert!(stalled.await.expect_err("aborted").is_cancelled());
    assert!(
        c.kill_switch(On, None, EMAIL)
            .await
            .expect("drained")
            .paused
    );
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    assert!(!c.fence(&forward, "GET", "/v1/a"));
}
