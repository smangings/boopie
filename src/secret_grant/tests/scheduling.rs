use super::*;

#[tokio::test(start_paused = true)]
async fn approval_deadline_fences_a_slow_fetch_at_release() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let seen = Arc::new(AtomicBool::new(false));
    let go = Arc::new(AtomicBool::new(false));
    let source = Arc::new(Slow {
        seen: seen.clone(),
        go: go.clone(),
    });
    let dir = temp_dir("scheduled-fetch");
    let push = Arc::new(Recorder::default());
    let hash = "aa".repeat(32);
    let svc = SecretService::open(
        &dir,
        vec![identity(
            "identity-a",
            &hash,
            &[("BAR", Permission::Approval)],
        )],
        source,
        push.clone(),
        "",
        Arc::new(AuditFile::open(&dir).expect("audit")),
        None,
    )
    .expect("service");
    svc.set_schedule(Schedule::test(
        r#"{"auto_deny_seconds":5}"#,
        0,
        push.clone(),
    ));
    let (tx, rx) = oneshot::channel();
    let request = query(&hash, &["BAR"], CMD_A, &"24".repeat(16));
    let Submit::Pending(id) = svc.handle("identity-a", &request, tx) else {
        panic!("pending")
    };
    assert_eq!(svc.approve(&id, "approver"), Decision::Done);
    tokio::task::yield_now().await;
    assert!(seen.load(Ordering::SeqCst));
    tokio::time::advance(Duration::from_secs(5)).await;
    go.store(true, Ordering::SeqCst);
    let reply = rx.await.expect("reply");
    assert!(!reply.approved && reply.credential.is_none());
    let audit = std::fs::read_to_string(dir.join("audit.log")).expect("audit");
    let shown = format!("{audit}{:?}{:?}", push.take(), svc.view(&id));
    assert!(!shown.contains("value-foo") && !shown.contains(&hash));
}

#[test]
fn scheduled_grant_never_fetches_or_persists_in_quiet_hours() {
    for action in ["queue", "deny"] {
        let w = world();
        let backup = Arc::new(Recorder::default());
        let schedule = Schedule::test(
            &format!(
                r#"{{"quiet":{{"start":"23:00","end":"00:01","action":"{action}"}},"auto_deny_seconds":5,"digest":"00:02"}}"#
            ),
            1,
            backup.clone(),
        );
        w.svc.set_schedule(schedule.clone());
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.hash_a,
            &["BAR"],
            CMD_A,
            &"aa".repeat(16),
        );
        match submit {
            Submit::Pending(id) => {
                assert_eq!(action, "queue");
                assert!(w.svc.read_grant(&id).is_none());
                assert!(w.svc.list_pending().is_empty());
                assert_eq!(w.svc.approve(&id, "backup"), Decision::NotFound);
                w.svc.set_now(1_700_000_005);
                w.svc.schedule_tick();
                assert_eq!(w.svc.waiting_count(), 0);
                assert_eq!(w.svc.approve(&id, "backup"), Decision::NotFound);
            }
            Submit::Replied => assert_eq!(action, "deny"),
        }
        let reply = rx.blocking_recv().expect("reply");
        assert!(!reply.approved && reply.credential.is_none());
        assert!(w.source.calls.lock().expect("calls").is_empty());
        assert!(w.push.take().is_empty());
        schedule.set_time(120);
        w.svc.schedule_tick();
        schedule.digest(w.push.as_ref());
        let summary = w.push.take();
        assert_eq!(summary.len(), 1);
        assert!(summary[0].body.contains(if action == "queue" {
            "Timed out: 1"
        } else {
            "Denied: 1"
        }));
        let audit = std::fs::read_to_string(w.dir.join("audit.log")).expect("audit");
        let shown = format!("{summary:?}{audit}");
        for value in [
            "value-bar",
            "BAR",
            CMD_A,
            &w.hash_a,
            "identity-a",
            "cargo test",
        ] {
            assert!(!shown.contains(value));
        }
        assert!(backup.take().is_empty());
    }
}

#[test]
fn delayed_secret_prompt_rechecks_the_binding_and_distinct_voter() {
    for tamper in [false, true] {
        let w = world_with_quorum(true);
        let backup = Arc::new(Recorder::default());
        let schedule = Schedule::test(
            r#"{"quiet":{"start":"23:00","end":"00:01","action":"queue"},"backup":{"notifier":"webhook","approver":"backup","after_seconds":3}}"#,
            59,
            backup.clone(),
        );
        w.svc.set_schedule(schedule.clone());
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.hash_a,
            &["FOO"],
            CMD_A,
            &"aa".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("queued")
        };
        schedule.set_time(60);
        w.svc.schedule_tick();
        let first = w.push.take();
        assert_eq!(first.len(), 1);
        assert_eq!(w.svc.approve(&id, "first"), Decision::Done);
        assert_eq!(w.svc.approve(&id, "FIRST"), Decision::AlreadyDecided);
        if tamper {
            let mut grant = w.svc.read_grant(&id).expect("original");
            grant.command_line = "edited".into();
            w.svc.write_grant(&grant).expect("edit");
        }
        lock(&w.svc.state)
            .waiters
            .get_mut(&id)
            .expect("waiting")
            .prompt = Prompt::Sent(Instant::now() - Duration::from_secs(3));
        w.svc.schedule_tick();
        w.svc.schedule_tick();
        assert!(w.source.calls.lock().expect("calls").is_empty());
        let reminders = backup.take();
        assert_eq!(reminders.len(), usize::from(!tamper));
        if !tamper {
            assert_eq!(reminders[0].click, Some(w.svc.page_url(&id)));
            assert_eq!(w.svc.approve(&id, "backup"), Decision::Done);
        }
        assert_eq!(rx.blocking_recv().expect("decision").approved, !tamper);
        let shown = format!("{first:?}{reminders:?}");
        for value in [
            "value-foo",
            "FOO",
            CMD_A,
            &w.hash_a,
            "identity-a",
            "cargo test",
        ] {
            assert!(!shown.contains(value));
        }
    }
}
