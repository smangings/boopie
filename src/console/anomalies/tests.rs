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
fn sessions_have_independent_histories_and_expired_entries_are_pruned() {
    let service = json!({"name":"api", "host":std::net::Ipv4Addr::LOCALHOST,
        "scheme":"http", "credential":{"header":"authorization","value_file":"key"}, "permission":"always"});
    let config = json!({"vaults":[
        {"name":"one", "services":[service], "anomalies":{"new_host":true,"requests_per_minute":1}},
        {"name":"two", "services":[service], "anomalies":{"off_hours_utc":{"start":0,"end":1}}}
    ]});
    let config = TrustConfig::parse(config.to_string().as_bytes()).expect("config");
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
