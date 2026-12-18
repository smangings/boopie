use super::*;
use crate::push::Recorder;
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
