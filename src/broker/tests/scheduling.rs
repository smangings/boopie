use super::*;
use crate::push::test_lane::{
    Stop::{Backoff, Blocked},
    TestLane,
};
use crate::schedule::Schedule;

#[tokio::test(start_paused = true)]
async fn scheduled_item_checks_live_state_before_delivery_and_retry() {
    for stop in [Blocked, Backoff] {
        for action in [
            "approve",
            "revoke",
            "disconnect",
            "expire",
            "drop owner",
            "live",
        ] {
            let lane = TestLane::new(stop).await;
            let mut settings = Settings::new(ORIGIN);
            settings.schedule = Schedule::test(
                r#"{"auto_deny_seconds":8,"backup":{"notifier":"webhook","approver":"backup","after_seconds":3}}"#,
                0,
                lane.notifier.clone(),
            );
            let f = fixture_with(temp_dir("item-guard"), settings);
            let rx = ask(&f.broker, fp(1), "mac", &reason_id("private reason"));
            let id = waiting(&f.broker).pop().expect("pending");
            advance(Duration::from_secs(3)).await;
            f.broker.schedule_tick();
            lane.enqueued().await;
            match action {
                "approve" => assert_eq!(f.broker.approve(&id, EMAIL, None), Decision::Done),
                "revoke" => assert!(f.broker.deny_list_add(&fp(1), EMAIL).expect("revoke")),
                "disconnect" => drop(rx),
                "expire" => advance(Duration::from_secs(5)).await,
                "drop owner" => {
                    let weak = Arc::downgrade(&f.broker);
                    drop(f.broker);
                    assert!(weak.upgrade().is_none());
                }
                _ => {}
            }
            lane.drain(action == "live", &[&f.secret, "private reason", EMAIL])
                .await;
        }
    }
}

fn scheduled() -> (Fixture, Arc<Recorder>) {
    let backup = Arc::new(Recorder::default());
    let mut settings = Settings::new(ORIGIN);
    settings.schedule = Schedule::test(
        r#"{"quiet":{"start":"23:00","end":"00:01","action":"queue"},"auto_deny_seconds":8,"backup":{"notifier":"webhook","approver":"backup","after_seconds":3},"digest":"00:02"}"#,
        59,
        backup.clone(),
    );
    (fixture_with(temp_dir("scheduled"), settings), backup)
}

#[tokio::test(start_paused = true)]
async fn cancelled_or_decided_requests_do_not_escalate() {
    for action in ["disconnect", "revoke", "deny", "approve"] {
        let (f, backup) = scheduled();
        let b = &f.broker;
        b.settings.schedule.set_time(60);
        let rx = ask(b, fp(1), "mac", &reason_id("private reason"));
        let id = waiting(b).pop().expect("pending");
        match action {
            "disconnect" => drop(rx),
            "revoke" => assert!(b.deny_list_add(&fp(1), EMAIL).expect("revoked")),
            "deny" => assert_eq!(b.deny(&id, EMAIL), Decision::Done),
            _ => assert_eq!(b.approve(&id, EMAIL, None), Decision::Done),
        }
        advance(Duration::from_secs(3)).await;
        b.schedule_tick();
        assert_eq!(b.waiting_count(), 0);
        assert!(backup.take().is_empty());
        assert!(!format!("{:?}", f.push.take()).contains(&f.secret));
    }
}

#[tokio::test(start_paused = true)]
async fn quiet_expiry_precedes_reminder_and_counts_only_once() {
    let (f, backup) = scheduled();
    let b = &f.broker;
    let mut rx = ask(b, fp(1), "mac", &reason_id("private reason"));
    let id = lock(&b.inner)
        .requests
        .keys()
        .next()
        .expect("queued")
        .clone();
    assert!(b.request_view(&id).is_none());
    assert_eq!(b.approve(&id, EMAIL, Some(1)), Decision::NotFound);
    assert!(
        f.push
            .take()
            .iter()
            .all(|p| !p.title.starts_with("Approve"))
    );
    advance(Duration::from_secs(8)).await;
    settle().await;
    assert_eq!(outcome(&mut rx), Some(false));
    assert_eq!(b.approve(&id, EMAIL, None), Decision::Expired);
    assert!(f.push.take().is_empty());
    b.settings.schedule.set_time(120);
    b.schedule_tick();
    b.schedule_tick();
    let pushes = f.push.take();
    assert_eq!(pushes.len(), 1);
    assert_eq!(
        pushes[0].body,
        "Approved: 0. Denied: 0. Timed out: 1.\nitem: 1"
    );
    assert!(backup.take().is_empty());
    assert_eq!(events(&f.dir).iter().filter(|e| *e == "expire").count(), 1);
    assert!(
        !format!(
            "{pushes:?}{:?}{:?}",
            audit_lines(&f.dir),
            b.request_view(&id)
        )
        .contains(&f.secret)
    );
}

#[tokio::test(start_paused = true)]
async fn backup_gets_only_the_gated_link_before_the_original_deadline() {
    let (f, backup) = scheduled();
    let b = &f.broker;
    let mut rx = ask(b, fp(1), "mac", &reason_id("private reason"));
    f.push.take();
    advance(Duration::from_secs(4)).await;
    b.settings.schedule.set_time(60);
    b.schedule_tick();
    let id = waiting(b).pop().expect("pending");
    let first = f.push.take();
    assert_eq!(first.len(), 1);
    assert!(backup.take().is_empty());
    advance(Duration::from_secs(3)).await;
    b.schedule_tick();
    b.schedule_tick();
    let prompts = backup.take();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].click, Some(b.page_url(&id)));
    assert!(f.push.take().is_empty());
    let shown = format!("{first:?}{prompts:?}");
    assert!(!shown.contains("private reason") && !shown.contains(&f.secret));
    assert_eq!(outcome(&mut rx), None);
    advance(Duration::from_secs(1)).await;
    assert_eq!(b.approve(&id, EMAIL, Some(1)), Decision::Expired);
    assert_eq!(outcome(&mut rx), Some(false));
    assert!(b.overview().windows.is_empty());
}
