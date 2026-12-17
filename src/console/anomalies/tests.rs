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
    assert_eq!(call(2, 0), [Reason::Volume(2)]);
    assert!(call(59, 86400).is_empty());
    assert!(call(60, 86401).is_empty()); // still three prior calls
    assert_eq!(call(62, 86402), [Reason::Volume(2)]); // only 59 and 60 remain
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

#[test]
fn closed_queue_reports_only_the_lost_batch_count_when_audit_recovers() {
    let (queue, receiver) = mpsc::channel(QUEUE_LEN);
    drop(receiver);
    let reporter = Reporter {
        queue,
        dropped: Arc::default(),
    };
    let state = temp_dir("anomaly-loss");
    let audit = AuditFile::open(&state).expect("audit");
    for _ in 0..3 {
        reporter.submit(vec![Alert {
            session: "private-marker".into(),
            vault: "one".into(),
            service: "api".into(),
            reason: Reason::NewHost,
        }]);
    }
    audit.fail_next_append(0);
    reporter.check_closed(&audit);
    assert_eq!(reporter.dropped.load(Ordering::Relaxed), 3);
    reporter.check_closed(&audit);
    reporter.check_closed(&audit);
    let log = std::fs::read_to_string(state.join(crate::audit::AUDIT_FILE)).expect("read");
    assert!(!log.contains("private-marker"));
    assert_eq!(log.matches("proxy_anomaly_dropped").count(), 1);
    assert!(log.contains(r#""batches":3"#));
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
    use crate::console::{OpenOpts, Start, lock};
    let creds = temp_dir("anomaly-creds");
    crate::testutil::write_private(&creds.join("key"), b"test-value");
    let config = vault_config();
    let host = config.service("one", "api").expect("service").host.clone();
    let opts = OpenOpts::new(format!("https://{host}"), "proxy");
    let console =
        Console::open(config, &temp_dir("anomaly-console"), &creds, opts).expect("console");
    let (id, token) = console
        .create_session_with_token("test", "operator", "one", &["api".into()], 1)
        .expect("session");
    let first_call = || {
        let Start::Forward(permit) = console.start_request(&token, "GET", &host, "/", "", b"")
        else {
            panic!("expected forward")
        };
        let alerts = console.fence(&permit, "GET", "/").expect("allowed");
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
            assert_eq!(second[0].reason, Reason::Volume(1));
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
