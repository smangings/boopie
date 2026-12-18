use super::*;
use crate::push::{Deliver, Failure, FanOut, Recorder};

#[test]
fn reject_ambiguous_or_unusable_settings_without_echoing_input() {
    let vars = &Vars::CONSOLE;
    let primary =
        NotifierSettings::from_lookup(vars, false, |k| (k == vars.list).then(|| "email".into()))
            .expect("primary");
    let parse = |raw: &str, primary: &NotifierSettings| {
        Schedule::parse(
            raw,
            vars,
            primary,
            Duration::from_secs(100),
            |_| Err("private-credential".into()),
            0,
        )
    };
    for raw in [
        "",
        "[]",
        r#"{"quiet":null}"#,
        r#"{"digest":"8:00"}"#,
        r#"{"digest":"12:60"}"#,
        r#"{"private-credential":true}"#,
        r#"{"digest":"24:00"}"#,
        r#"{"quiet":{"start":"12:00","end":"12:00","action":"queue"}}"#,
        r#"{"quiet":{"start":"12:00","end":"12:01","action":"allow"}}"#,
        r#"{"auto_deny_seconds":0}"#,
        r#"{"auto_deny_seconds":101}"#,
        r#"{"backup":{"notifier":"email","approver":"backup","after_seconds":5}}"#,
        r#"{"backup":{"notifier":"webhook,signal","approver":"backup","after_seconds":5}}"#,
        r#"{"backup":{"notifier":"webhook","approver":"uid:0","after_seconds":5}}"#,
        r#"{"backup":{"notifier":"webhook","approver":"backup","after_seconds":0}}"#,
        r#"{"auto_deny_seconds":5,"backup":{"notifier":"webhook","approver":"backup","after_seconds":5}}"#,
    ] {
        assert_eq!(parse(raw, &primary).expect_err("invalid settings"), INVALID);
    }
    let error = parse(
        r#"{"backup":{"notifier":"webhook","approver":"private-identity","after_seconds":5}}"#,
        &primary,
    )
    .expect_err("credential failure");
    assert_eq!(error, "backup notifier unavailable");
    assert!(parse(r#"{"digest":"02:00"}"#, &NotifierSettings::default()).is_err());
}

#[test]
fn half_open_utc_intervals_do_not_change_the_deadline() {
    for (start, end) in [(1, 4), (22, 2)] {
        let s = Schedule::test(
            &format!(
                r#"{{"quiet":{{"start":"{start:02}:00","end":"{end:02}:00","action":"deny"}},"auto_deny_seconds":30}}"#
            ),
            0,
            Arc::new(Recorder::default()),
        );
        for (time, denied) in [
            (start * 3600 - 1, false),
            (start * 3600, true),
            (end * 3600 - 1, true),
            (end * 3600, false),
        ] {
            s.set_time(DAY + time);
            assert_eq!(s.start().is_none(), denied);
        }
        assert_eq!(s.wait(Duration::from_secs(5)).as_secs(), 5);
        assert_eq!(s.wait(Duration::from_secs(100)).as_secs(), 30);
    }
}

#[test]
fn daily_rollover_is_bounded_and_quiet_time_defers_one_summary() {
    let primary = Recorder::default();
    let schedule = Schedule::test(
        r#"{"quiet":{"start":"22:00","end":"07:00","action":"deny"},"digest":"23:30"}"#,
        0,
        Arc::new(Recorder::default()),
    );
    schedule.record(Outcome::Approved, Some("read"));
    schedule.record(Outcome::Denied, None);
    schedule.record(Outcome::Expired, Some("private@identity"));
    for n in 0..20 {
        schedule.record(Outcome::Denied, Some(&format!("svc-{n}")));
    }
    for t in [DAY - 1, DAY, DAY + 1] {
        schedule.set_time(t);
        schedule.digest(&primary);
    }
    assert!(primary.take().is_empty());
    let morning = DAY + 7 * 3600;
    for t in [morning, morning, morning - 1, morning + 1] {
        schedule.set_time(t);
        schedule.digest(&primary);
    }
    let sent = primary.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].priority, Priority::Default);
    assert!(sent[0].click.is_none());
    assert!(
        sent[0]
            .body
            .starts_with("Approved: 1. Denied: 21. Timed out: 1.")
    );
    assert!(sent[0].body.contains("read: 1"));
    assert!(!sent[0].body.contains("private"));
    assert_eq!(sent[0].body.lines().count(), 9);
    schedule.set_time(morning + DAY);
    schedule.digest(&primary);
    assert_eq!(
        primary.take()[0].body,
        "Approved: 0. Denied: 0. Timed out: 0."
    );
}

struct Down;
#[async_trait::async_trait]
impl Deliver for Down {
    fn name(&self) -> &'static str {
        "backup"
    }
    async fn deliver(&self, _: &Push) -> Result<(), Failure> {
        Err(Failure::Connect)
    }
}

#[tokio::test(start_paused = true)]
async fn failed_backup_is_one_attempt_and_never_logs_the_link_or_actor() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let fanout = FanOut::with_log(
        vec![Arc::new(Down)],
        Arc::new(move |line| tx.send(line.to_owned()).expect("capture")),
    );
    let schedule = Schedule::test(
        r#"{"backup":{"notifier":"webhook","approver":"private-actor","after_seconds":2}}"#,
        0,
        Arc::new(fanout),
    );
    let mut prompt = schedule.start().expect("open");
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..2 {
        schedule.dispatch(&mut prompt, None, "private-link".into(), |_| true, |_| true);
    }
    assert_eq!(
        rx.recv().await.expect("failure logged"),
        "push failed: backup cannot connect"
    );
    assert!(!schedule.due(prompt));
    assert!(!format!("{schedule:?}").contains("private"));
}
