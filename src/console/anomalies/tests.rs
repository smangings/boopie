use super::*;
use crate::console::sessions::new_session;
use crate::testutil::temp_dir;
use serde_json::json;

#[test]
fn settings_are_optional_strict_and_do_not_echo_bad_input() {
    let empty = TrustConfig::parse(br#"{"vaults":[{"name":"lab"}]}"#).expect("defaults");
    assert_eq!(empty.vaults[0].anomalies, Anomalies::default());
    let duplicate =
        br#"{"vaults":[{"name":"lab","anomalies":{"new_host":true,"new_host":false}}]}"#;
    assert!(TrustConfig::parse(duplicate).is_err());
    for invalid in [
        json!([]),
        json!({"off_hours_utc": [8,10]}),
        json!({"private-marker": true}),
        json!({"new_host": "private-marker"}),
        json!({"requests_per_minute": null}),
        json!({"requests_per_minute": -1}),
        json!({"requests_per_minute": 0}),
        json!({"requests_per_minute": 10001}),
        json!({"off_hours_utc": {"start": 7}}),
        json!({"off_hours_utc": {"start": 7, "end": 7}}),
        json!({"off_hours_utc": {"start": 24, "end": 0}}),
        json!({"off_hours_utc": {"start": 0, "end": 24}}),
        json!({"off_hours_utc": {"start": 1, "end": 2, "private-marker": 3}}),
    ] {
        let config = json!({"vaults":[{"name":"lab", "anomalies":invalid}]});
        let error = TrustConfig::parse(config.to_string().as_bytes()).expect_err("bad config");
        assert!(error.contains("anomalies"));
        assert!(!error.contains("private-marker"));
    }
}

#[test]
fn volume_uses_a_bounded_rolling_window_and_not_wall_time() {
    let mut history = History::default();
    let settings = Anomalies {
        requests_per_minute: Some(2),
        ..Default::default()
    };
    let at = Instant::now();
    let mut call =
        |secs, unix| history.observe(settings, "a", at + Duration::from_secs(secs), unix);
    assert!(call(0, 59).is_empty());
    assert!(call(1, 60).is_empty());
    let spike = Reason::VolumeSpike {
        requests_per_minute: 2,
    };
    assert_eq!(call(2, 0), [spike]);
    assert!(call(59, 86400).is_empty());
    assert!(call(60, 86401).is_empty()); // still three prior calls
    assert_eq!(call(62, 86402), [spike]); // only 59 and 60 remain
    for _ in 0..1000 {
        assert!(call(62, 86402).is_empty());
    }
    assert_eq!(history.recent.len(), 3);
    assert!(
        history
            .observe(settings, "a", at + Duration::from_secs(122), 86402)
            .is_empty()
    );
    assert_eq!(history.recent.len(), 1);
}

#[test]
fn sustained_spikes_alert_at_most_once_per_session_per_minute() {
    let at = Instant::now();
    let mut history = History::default();
    let settings = Anomalies {
        requests_per_minute: Some(120),
        ..Default::default()
    };
    // 121 calls every 60 seconds. After the first crossing, one call ages
    // out on each subsequent arrival, including under a backwards wall clock.
    let mut spikes = Vec::new();
    for i in 0..500 {
        let now = at + Duration::from_millis(i * 496);
        if !history.observe(settings, "a", now, 500 - i).is_empty() {
            spikes.push(i);
        }
    }
    assert_eq!(spikes, [120, 241, 362, 483]);
}

#[tokio::test]
async fn simultaneous_detections_share_one_push_but_not_one_audit_record() {
    let pushes = Arc::new(crate::push::Recorder::default());
    let console = open(&temp_dir("anomaly-batch"), Some(pushes.clone()));
    console.enqueue_anomalies(vec![
        alert(),
        Alert {
            reason: Reason::OffHours,
            ..alert()
        },
    ]);
    console.flush_anomalies().await;
    let sent = pushes.take();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].body.contains("10000") && sent[0].body.contains("off-hours"));
    let summary = console
        .reporter
        .get()
        .expect("reporter")
        .take_summary()
        .expect("summary");
    assert_eq!(summary.detections.len(), 2);
}

#[test]
fn utc_intervals_are_half_open_and_can_cross_midnight() {
    let mut history = History::default();
    let at = Instant::now();
    let mut call = |start, end, hour: u64| {
        let settings = Anomalies {
            off_hours_utc: Some(Hours { start, end }),
            ..Default::default()
        };
        history.observe(settings, "a", at, hour * 3600u64)
    };
    assert!(call(22, 6, 21).is_empty());
    assert_eq!(call(22, 6, 22), [Reason::OffHours]);
    assert!(call(22, 6, 24).is_empty());
    assert!(call(22, 6, 29).is_empty());
    assert!(call(22, 6, 54).is_empty()); // 06:00 after a quiet night
    assert_eq!(call(22, 6, 70), [Reason::OffHours]);
    assert!(call(8, 10, 106).is_empty());
    assert_eq!(call(8, 10, 128), [Reason::OffHours]);
}

fn alert() -> Alert {
    Alert {
        unix: 123,
        session: "a".repeat(32),
        vault: "b".repeat(64),
        service: "c".repeat(64),
        reason: Reason::VolumeSpike {
            requests_per_minute: 10000,
        },
    }
}

fn open(state: &std::path::Path, notifier: Option<Arc<dyn Notifier>>) -> Arc<Console> {
    let creds = temp_dir("anomaly-creds");
    crate::testutil::write_private(&creds.join("key"), b"test-value");
    let config = vault_config();
    let host = &config.service("one", "api").expect("service").host;
    let mut opts = crate::console::OpenOpts::new(format!("https://{host}"), "proxy");
    opts.notifier = notifier;
    Console::open(config, state, &creds, opts).expect("console")
}

#[tokio::test]
async fn closed_queue_and_omitted_counts_survive_a_failed_append() {
    let state = temp_dir("anomaly-loss");
    let console = open(&state, Some(Arc::new(crate::push::Recorder::default())));
    let reporter = console
        .reporter
        .get_or_init(|| Reporter::new(console.notifier.as_ref()));
    let pushes = reporter.pushes.as_ref().expect("worker");
    pushes.worker.abort();
    tokio::time::timeout(Duration::from_secs(5), pushes.queue.closed())
        .await
        .expect("closed");
    for _ in 0..SUMMARY_LIMIT + 1 {
        console.enqueue_anomalies(vec![alert()]);
    }
    console.audit.fail_next_append(0);
    console.audit("attempt", json!({}));
    console.enqueue_anomalies(vec![alert()]);
    console.audit("next", json!({"path": "d".repeat(64)}));
    console.audit("last", json!({}));
    let log = std::fs::read_to_string(state.join(crate::audit::AUDIT_FILE)).expect("read");
    assert!(!log.contains(&"d".repeat(64)));
    assert_eq!(log.matches("proxy_anomalies").count(), 1);
    let record: Value = serde_json::from_str(
        log.lines()
            .find(|s| s.contains("proxy_anomalies"))
            .expect("summary"),
    )
    .expect("record");
    assert_eq!(record["event"], "next");
    assert_eq!(record["path_redacted"], true);
    let summary = &record["proxy_anomalies"];
    assert_eq!(summary["omitted_detections"], SUMMARY_LIMIT + 1);
    assert_eq!(summary["dropped_push_batches"], SUMMARY_LIMIT + 2);
    assert_eq!(summary["detections"][0]["unix"], 123);
}

#[test]
fn a_large_ordinary_record_wins_and_the_next_one_carries_loss_counts() {
    let state = temp_dir("anomaly-size");
    let console = open(&state, None);
    for _ in 0..SUMMARY_LIMIT + 2 {
        console.enqueue_anomalies(vec![alert()]);
    }
    let size = 1024 * 1024 - 512;
    console.audit("large", json!({"data": "x".repeat(size)}));
    for _ in 0..SUMMARY_LIMIT + 1 {
        console.enqueue_anomalies(vec![alert()]);
    }
    console.audit("next", json!({"session": "different"}));
    let log = std::fs::read_to_string(state.join(crate::audit::AUDIT_FILE)).expect("log");
    let mut lines = log.lines().rev();
    let next: Value = serde_json::from_str(lines.next().expect("next")).expect("json");
    let large: Value = serde_json::from_str(lines.next().expect("large")).expect("json");
    assert_eq!(large["data"].as_str().expect("data").len(), size);
    assert!(large.get("proxy_anomalies").is_none());
    assert_eq!(next["session"], "different");
    let summary = &next["proxy_anomalies"];
    assert_eq!(
        summary["detections"].as_array().expect("alerts").len(),
        SUMMARY_LIMIT
    );
    assert_eq!(summary["omitted_detections"], SUMMARY_LIMIT + 3);
    assert_eq!(summary["dropped_push_batches"], 0);
}

#[test]
fn a_blocked_notifier_cannot_keep_the_console_locked_or_resume_queued_work() {
    struct Gate {
        entered: tokio::sync::Notify,
        release: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        calls: AtomicU64,
    }
    impl Notifier for Gate {
        fn send(&self, _: Push) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if let Some(release) = lock(&self.release).take() {
                self.entered.notify_one();
                let _ = release.blocking_recv();
            }
        }
    }
    let state = temp_dir("anomaly-reopen");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (resume, release) = tokio::sync::oneshot::channel();
    let gate = Arc::new(Gate {
        entered: tokio::sync::Notify::new(),
        release: Mutex::new(Some(release)),
        calls: AtomicU64::new(0),
    });
    let log = || std::fs::read_to_string(state.join(crate::audit::AUDIT_FILE)).expect("log");
    let (reopened, before_release) = runtime.block_on(async {
        let console = open(&state, Some(gate.clone()));
        console.enqueue_anomalies(vec![alert(), alert()]);
        tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .expect("stalled");
        console.enqueue_anomalies(vec![alert()]);
        let pushes = console
            .reporter
            .get()
            .expect("reporter")
            .pushes
            .as_ref()
            .expect("pushes");
        let queue = pushes.queue.clone();
        drop(console);
        tokio::time::timeout(Duration::from_secs(5), queue.closed())
            .await
            .expect("backlog cancelled");
        let reopened = open(&state, Some(gate.clone()));
        reopened.audit("reopened", json!({}));
        (reopened, log())
    });
    resume.send(()).expect("release");
    drop(runtime); // join the already-started blocking callback
    assert_eq!(gate.calls.load(Ordering::Relaxed), 1);
    assert!(!before_release.contains("proxy_anomalies"));
    assert_eq!(log(), before_release);
    drop(reopened);
}

fn vault_config() -> TrustConfig {
    let service = json!({"name":"api", "host":std::net::Ipv4Addr::LOCALHOST,
        "scheme":"http", "credential":{"header":"authorization","value_file":"key"}, "permission":"always"});
    let config = json!({"vaults":[
        {"name":"one", "services":[service], "anomalies":{"new_host":true,"requests_per_minute":1}},
        {"name":"two", "services":[service], "anomalies":{"off_hours_utc":{"start":0,"end":1}}}
    ]});
    TrustConfig::parse(config.to_string().as_bytes()).expect("config")
}

#[test]
fn reload_forgets_removed_destinations_disabled_checks_and_changed_intervals() {
    let mut config = vault_config();
    config.vaults[0].anomalies = Anomalies {
        new_host: true,
        off_hours_utc: Some(Hours { start: 0, end: 6 }),
        ..Default::default()
    };
    let mut sessions = SessionStore::load(&temp_dir("anomaly-reload")).expect("store");
    let (session, _) =
        new_session(&config, "test", "operator", "one", &["api".into()], 1, 0).expect("session");
    let id = session.id.clone();
    sessions.insert(session).expect("save");
    let mut tracker = Tracker::default();
    let observe = |tracker: &mut Tracker, config: &TrustConfig| {
        let host = &config.service("one", "api").expect("service").host;
        tracker
            .observe(config, &id, "one", "api", host, 0)
            .into_iter()
            .map(|alert| alert.reason)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        observe(&mut tracker, &config),
        [Reason::NewHost, Reason::OffHours]
    );
    assert!(observe(&mut tracker, &config).is_empty());
    let mut removed = config.clone();
    removed.vaults[0].services.clear();
    tracker.reload(&sessions, &config, &removed);
    tracker.reload(&sessions, &removed, &config);
    assert_eq!(observe(&mut tracker, &config), [Reason::NewHost]);

    let mut changed = config.clone();
    changed.vaults[0].anomalies.off_hours_utc = Some(Hours { start: 0, end: 5 });
    tracker.reload(&sessions, &config, &changed);
    assert_eq!(observe(&mut tracker, &changed), [Reason::OffHours]);
    let mut off = changed.clone();
    off.vaults[0].anomalies = Anomalies::default();
    tracker.reload(&sessions, &changed, &off);
    assert!(!tracker.0.contains_key(&id));
    tracker.reload(&sessions, &off, &changed);
    assert_eq!(
        observe(&mut tracker, &changed),
        [Reason::NewHost, Reason::OffHours]
    );
}

#[test]
fn ending_or_reopening_an_expired_session_clears_its_history() {
    use crate::console::Start;
    let console = open(&temp_dir("anomaly-console"), None);
    let host = console
        .config()
        .service("one", "api")
        .expect("service")
        .host
        .clone();
    let (id, token) = console
        .create_session_with_token("test", "operator", "one", &["api".into()], 1)
        .expect("session");
    let first_call = || {
        let Start::Forward(permit) = console.start_request(&token, "GET", &host, "/", "", b"")
        else {
            panic!("expected forward")
        };
        let alerts = console
            .register_dispatch(&permit, "GET", "/", Some(u64::MAX))
            .expect("allowed")
            .alerts;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].reason, Reason::NewHost);
    };
    let tracked = || lock(&console.inner).anomalies.0.contains_key(&id);
    first_call();
    console.set_hours(&id, "operator", 2).expect("extend");
    assert!(tracked());
    lock(&console.inner)
        .sessions
        .update(&id, |session| {
            session.ends_unix = 0;
            Ok(())
        })
        .expect("expire");
    console.set_hours(&id, "operator", 1).expect("reopen");
    assert!(!tracked());
    first_call();
    console.stop_session(&id, "operator").expect("end");
    assert!(!tracked());
}

#[test]
fn sessions_have_independent_histories_and_expired_entries_are_pruned() {
    let config = vault_config();
    let mut sessions = SessionStore::load(&temp_dir("anomaly-state")).expect("store");
    let mut tracker = Tracker::default();
    for (vault, hours) in [("one", 1), ("one", 2), ("two", 2)] {
        let (session, _) = new_session(
            &config,
            "test",
            "operator",
            vault,
            &["api".into()],
            hours,
            0,
        )
        .expect("session");
        let host = &config.service(vault, "api").expect("service").host;
        let first = tracker.observe(&config, &session.id, vault, "api", host, 0);
        let second = tracker.observe(&config, &session.id, vault, "api", host, 0);
        assert_eq!(first.len(), 1);
        if vault == "one" {
            assert_eq!(first[0].reason, Reason::NewHost);
            assert_eq!(second.len(), 1);
            assert_eq!(
                second[0].reason,
                Reason::VolumeSpike {
                    requests_per_minute: 1
                }
            );
        } else {
            assert_eq!(first[0].reason, Reason::OffHours);
            assert!(second.is_empty());
        }
        sessions.insert(session).expect("save");
    }
    tracker.prune(&sessions, 3600);
    assert_eq!(tracker.0.len(), 2);
    tracker.prune(&sessions, 7200);
    assert!(tracker.0.is_empty());
}
