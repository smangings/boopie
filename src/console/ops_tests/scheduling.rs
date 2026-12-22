use super::*;
use crate::push::Recorder;
use crate::push::test_lane::{
    Stop::{Backoff, Blocked},
    TestLane,
};
use crate::schedule::Schedule;
use std::net::{IpAddr, Ipv4Addr};

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const RULES: &str = r#"{"quiet":{"start":"23:00","end":"00:01","action":"queue"},"auto_deny_seconds":50,"backup":{"notifier":"webhook","approver":"backup","after_seconds":3},"digest":"00:02"}"#;

fn scheduled(config: &str, rules: &str) -> (Fix, Arc<Recorder>, Arc<Recorder>) {
    let mut f = fixture(config);
    let primary = Arc::new(Recorder::default());
    let backup = Arc::new(Recorder::default());
    let c = Arc::get_mut(&mut f.console).expect("exclusive");
    c.notifier = Some(primary.clone());
    c.schedule = Schedule::test(rules, 59, backup.clone());
    c.approval_wait = c.schedule.wait(c.approval_wait);
    (f, primary, backup)
}

#[tokio::test(start_paused = true)]
async fn queued_requests_are_invisible_until_live_and_backup_never_changes_quorum() {
    let mut config: Value = serde_json::from_str(FULL).expect("trust");
    config["vaults"][0]["approvers"] = json!([EMAIL, "backup"]);
    config["vaults"][0]["services"][0]["two_person"] = json!(true);
    let (f, primary, backup) = scheduled(&config.to_string(), RULES);
    let c = &f.console;
    let mut hold = held(start(&f, "GET", "/v1/private"));
    let id = &hold.approval_id;
    let ticket = c.start_connection(PEER).expect("ticket");
    assert_eq!(hold.deadline, lock(&c.inner).pending[id].deadline);
    assert!(c.connection_code(&ticket.id).is_none());
    assert!(c.decide_connection(&ticket.id, EMAIL, None).is_err());
    assert!(c.approvals_for(EMAIL).is_empty());
    assert!(c.approve(id, EMAIL, ApproveMode::Once).is_err());
    tokio::time::advance(Duration::from_secs(5)).await;
    c.schedule_tick();
    assert!(primary.take().is_empty() && backup.take().is_empty());
    c.schedule.set_time(60);
    c.schedule_tick();
    c.schedule_tick();
    assert_eq!(c.connection_code(&ticket.id), Some(ticket.code.clone()));
    let prompts = primary.take();
    assert_eq!(prompts.len(), 2);
    assert!(backup.take().is_empty());
    c.approve(id, EMAIL, ApproveMode::Once).expect("first vote");
    tokio::time::advance(Duration::from_secs(3)).await;
    c.schedule_tick();
    c.schedule_tick();
    let reminders = backup.take();
    assert_eq!(reminders.len(), 2);
    assert!(primary.take().is_empty());
    assert!(c.approve(id, EMAIL, ApproveMode::Once).is_err());
    assert!(c.approve(id, "outside", ApproveMode::Once).is_err());
    assert!(hold.rx.try_recv().is_err());
    let page = text(send(c, get(&format!("/approvals/{id}"))).await).await;
    assert!(page.contains("1 of 2"));
    c.approve(id, "backup", ApproveMode::Once)
        .expect("second vote");
    assert!(hold.rx.try_recv().expect("decision").is_some());
    c.decide_connection(&ticket.id, EMAIL, None).expect("deny");
    c.schedule.set_time(120);
    c.schedule_tick();
    let summary = primary.take();
    assert_eq!(summary.len(), 1);
    assert_eq!(
        summary[0].body,
        "Approved: 1. Denied: 1. Timed out: 0.\nconnection: 1"
    );
    let pushes = format!("{prompts:?}{reminders:?}{summary:?}");
    assert!(!pushes.contains("private") && !pushes.contains(&ticket.code));
    let shown = format!("{page}{pushes}{:?}", audit(&f));
    for value in [ticket.secret.as_str(), f.token.as_str(), "up-value"] {
        assert!(!shown.contains(value));
    }
}

#[tokio::test(start_paused = true)]
async fn a_pause_retires_both_queued_proxy_and_connect_prompts() {
    use crate::admin_api::SwitchAction::{Off, On};
    let (f, primary, backup) = scheduled(FULL, RULES);
    let c = &f.console;
    let mut hold = held(start(&f, "GET", "/v1/private"));
    let ticket = c.start_connection(PEER).expect("ticket");
    c.kill_switch(On, None, EMAIL).await.expect("pause");
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    primary.take();
    c.schedule.set_time(60);
    c.schedule_tick();
    tokio::time::advance(Duration::from_secs(4)).await;
    c.schedule_tick();
    assert!(hold.rx.try_recv().expect("cancelled").is_none());
    assert!(c.connection_code(&ticket.id).is_none());
    assert!(primary.take().is_empty() && backup.take().is_empty());
}

#[tokio::test(start_paused = true)]
async fn requested_windows_share_quiet_hours_and_backup_without_disclosing_the_reason() {
    let (f, primary, backup) = scheduled(FULL, RULES);
    let c = &f.console;
    let input = crate::agent_api::ElevationRequest {
        service: "other".into(),
        tool: None,
        minutes: 1,
        reason: "Review inventory".into(),
    };
    let wait = c.request_window(&f.token, input).ok().expect("queued");
    assert!(c.approvals_for(EMAIL).is_empty());
    assert!(c.approve_requested(&wait.id, EMAIL).is_err());
    assert!(primary.take().is_empty());
    c.schedule.set_time(60);
    c.schedule_tick();
    tokio::time::advance(Duration::from_secs(4)).await;
    c.schedule_tick();
    for pushes in [primary.take(), backup.take()] {
        assert_eq!(pushes.len(), 1);
        assert!(!format!("{pushes:?}").contains("inventory"));
    }
    c.approve_requested(&wait.id, EMAIL).expect("approve");
    assert_eq!(c.windows()[0].tool, None);
    forwarded(start_on(&f, OTHER, "GET", "/"));
}

#[tokio::test]
async fn disconnected_waiters_cannot_recycle_prompt_capacity() {
    let (f, primary, _) = scheduled(FULL, RULES);
    f.console.schedule.set_time(61);
    for _ in 0..MAX_PENDING_PER_SESSION {
        drop(held(start(&f, "GET", "/v1/private")));
        f.console.schedule_tick();
    }
    assert!(lock(&f.console.inner).pending.is_empty());
    assert!(matches!(
        start(&f, "GET", "/v1/private"),
        Start::Stop(Stop { status: 503, .. })
    ));
    assert_eq!(primary.take().len(), MAX_PENDING_PER_SESSION);
    for (_, deadline) in &mut lock(&f.console.inner).abandoned {
        *deadline = Instant::now();
    }
    drop(held(start(&f, "GET", "/v1/private")));
}

#[tokio::test(start_paused = true)]
async fn no_escalation_for_an_ineligible_backup_or_after_cancellation() {
    let mut config: Value = serde_json::from_str(FULL).expect("trust");
    config["vaults"][0]["approvers"] = json!([EMAIL, "other"]);
    let (f, primary, backup) = scheduled(&config.to_string(), RULES);
    f.console.schedule.set_time(61);
    let hold = held(start(&f, "GET", "/v1/private"));
    tokio::time::advance(Duration::from_secs(4)).await;
    f.console.schedule_tick();
    assert!(backup.take().is_empty());
    f.console.deny(&hold.approval_id, EMAIL).expect("deny");
    primary.take();
    f.console.schedule.set_time(59);
    let mut cancelled = held(start(&f, "GET", "/v1/private"));
    let ticket = f.console.start_connection(PEER).expect("ticket");
    std::fs::write(&f.config_path, REDUCED).expect("trust");
    f.console.reload("test").expect("reload");
    f.console.schedule.set_time(61);
    f.console.schedule_tick();
    assert!(cancelled.rx.try_recv().expect("cancelled").is_none());
    assert!(f.console.connection_code(&ticket.id).is_none());
    let disconnected = held(start(&f, "GET", "/v1/private"));
    primary.take();
    drop(disconnected);
    tokio::time::advance(Duration::from_secs(4)).await;
    f.console.schedule_tick();
    assert!(lock(&f.console.inner).pending.is_empty());
    assert!(primary.take().is_empty() && backup.take().is_empty());
}

#[tokio::test(start_paused = true)]
async fn scheduled_hold_rechecks_the_waiter_and_voter_before_each_attempt() {
    for stop in [Blocked, Backoff] {
        for action in [
            "disconnect",
            "settle",
            "backup voted",
            "other voted",
            "quiet",
        ] {
            let lane = TestLane::new(stop).await;
            let mut config: Value = serde_json::from_str(FULL).expect("config");
            config["vaults"][0]["services"][0]["two_person"] = json!(true);
            let mut f = fixture(&config.to_string());
            let c = Arc::get_mut(&mut f.console).expect("exclusive");
            c.notifier = Some(Arc::new(Recorder::default()));
            c.schedule = Schedule::test(RULES, 60, lane.notifier.clone());
            let hold = held(start(&f, "GET", "/v1/private"));
            let c = &f.console;
            tokio::time::advance(Duration::from_secs(3)).await;
            c.schedule_tick();
            lane.enqueued().await;
            match action {
                "disconnect" => drop(hold),
                "settle" => c.deny(&hold.approval_id, EMAIL).expect("deny"),
                "quiet" => c.schedule.set_time(0),
                _ => {
                    let first = if action == "backup voted" {
                        "BACKUP"
                    } else {
                        EMAIL
                    };
                    c.approve(&hold.approval_id, first, ApproveMode::Once)
                        .expect("first vote");
                }
            }
            // No scheduler tick after the state change.
            lane.drain(
                action == "other voted",
                &[&f.token, "up-value", "/v1/private", EMAIL],
            )
            .await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unrelated_trust_change_cancels_ordinary_holds_and_queued_prompts() {
    for deferred in [false, true] {
        let lane = TestLane::new(Blocked).await;
        let mut f = fixture(FULL);
        let c = Arc::get_mut(&mut f.console).expect("exclusive");
        if deferred {
            c.notifier = Some(lane.notifier.clone());
            c.schedule = Schedule::test(
                r#"{"quiet":{"start":"23:00","end":"00:01","action":"queue"}}"#,
                59,
                Arc::new(Recorder::default()),
            );
        } else {
            c.notifier = Some(Arc::new(Recorder::default()));
            c.schedule = Schedule::test(
                r#"{"backup":{"notifier":"webhook","approver":"backup","after_seconds":3}}"#,
                60,
                lane.notifier.clone(),
            );
        }
        let mut hold = held(start(&f, "GET", "/v1/private"));
        f.console.schedule.set_time(60);
        tokio::time::advance(Duration::from_secs(3)).await;
        f.console.schedule_tick();
        lane.enqueued().await;
        f.console.reload("test").expect("unchanged");
        assert!(f.console.approval(&hold.approval_id).is_some());
        let mut config: Value = serde_json::from_str(FULL).expect("config");
        let mut extra = config["vaults"][0]["services"][1].clone();
        extra["name"] = json!("extra");
        extra["host"] = json!(format!("extra.{OTHER}"));
        config["vaults"][0]["services"]
            .as_array_mut()
            .expect("services")
            .push(extra);
        std::fs::write(&f.config_path, config.to_string()).expect("trust");
        f.console.reload("test").expect("unrelated change");
        assert!(hold.rx.try_recv().expect("cancelled").is_none());
        lane.drain(false, &[&f.token, "up-value"]).await;
    }
}

#[tokio::test(start_paused = true)]
async fn deferred_connection_checks_approval_before_redemption_and_retry() {
    use crate::console::connections::Scope;
    for stop in [Blocked, Backoff] {
        for action in ["approve", "expire", "live"] {
            let lane = TestLane::new(stop).await;
            let (mut f, _, _) = scheduled(
                FULL,
                r#"{"quiet":{"start":"23:00","end":"00:01","action":"queue"},"auto_deny_seconds":5}"#,
            );
            Arc::get_mut(&mut f.console).expect("exclusive").notifier = Some(lane.notifier.clone());
            let c = &f.console;
            let ticket = c.start_connection(PEER).expect("ticket");
            c.schedule.set_time(60);
            c.schedule_tick();
            lane.enqueued().await;
            match action {
                "approve" => c
                    .decide_connection(
                        &ticket.id,
                        EMAIL,
                        Some(Scope {
                            vault: "lab".into(),
                            services: vec!["up".into()],
                            hours: 1,
                        }),
                    )
                    .expect("approved but not redeemed"),
                "expire" => tokio::time::advance(Duration::from_secs(5)).await,
                _ => {}
            }
            lane.drain(
                action == "live",
                &[&ticket.secret, &ticket.code, &f.token, "up-value"],
            )
            .await;
        }
    }
}

#[test]
fn quiet_denial_never_issues_a_connection_or_hold() {
    let (f, primary, _) = scheduled(
        FULL,
        r#"{"quiet":{"start":"00:00","end":"00:01","action":"deny"}}"#,
    );
    assert!(matches!(
        start(&f, "GET", "/v1/private"),
        Start::Stop(Stop { status: 403, .. })
    ));
    assert!(f.console.start_connection(PEER).is_err());
    assert!(primary.take().is_empty());
    assert!(f.console.approvals().is_empty());
    assert!(!format!("{:?}", audit(&f)).contains("/v1/private"));
}
