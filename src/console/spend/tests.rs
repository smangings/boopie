use super::*;
use crate::console::sessions::SessionFile;
use crate::console::{Console, OpenOpts, Start, TrustConfig, lock};
use crate::testutil::{temp_dir, write_private};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;

fn config() -> Value {
    let service = |name, rate| {
        json!({"name":name,"host":format!("{name}.example.com"), "scheme":"https",
        "credential":{"header":"x-key","value_file":"key"},"permission":"always",
        "spend":{"input_micros_per_million":rate,"output_micros_per_million":200000,"shared":{"tokens":100}}})
    };
    json!({"vaults":[{"name":"lab","session_spend":{"cost_micros":1},"services":[service("first",100000),service("second",300000)]}]})
}

fn parse(config: &Value) -> TrustConfig {
    TrustConfig::parse(config.to_string().as_bytes()).expect("trust config")
}

fn open(dir: &Path, config: &Value) -> Arc<Console> {
    let creds = temp_dir("spend-creds");
    write_private(&creds.join("key"), b"private-key-marker");
    Console::open(
        parse(config),
        dir,
        &creds,
        OpenOpts::new("https://example.com", "proxy"),
    )
    .expect("open console")
}

fn session(console: &Console) -> (String, String) {
    let (id, token) = console
        .create_session_with_token(
            "test",
            "operator",
            "lab",
            &["first".into(), "second".into()],
            1,
        )
        .expect("create session");
    (id, token.to_string())
}

fn start(console: &Console, token: &str, host: &str) -> crate::console::ForwardNow {
    let Start::Forward(call) = console.start_request(token, "POST", host, "/", "", b"{}") else {
        panic!("not authorized")
    };
    call
}

fn reserve<'a>(c: &'a Console, call: &'a crate::console::ForwardNow) -> Reservation<'a> {
    c.register_dispatch(call, "POST", "/", Some(u64::MAX))
        .expect("dispatch")
        .reservation
        .expect("reservation")
}

const FIRST: &str = "first.example.com";
const SECOND: &str = "second.example.com";
const ONE: &[u8] = br#"{"usage":{"input_tokens":1,"output_tokens":0}}"#;

#[test]
fn invalid_settings_and_ambiguous_usage_fail_closed() {
    for invalid in [
        json!(null),
        json!([]),
        json!({}),
        json!({"shared":{"tokens":0}}),
        json!({"input_micros_per_million":1}),
        json!({"shared":{"tokens":"private-marker"}}),
        json!({"private-marker":1}),
    ] {
        let mut raw = config();
        raw["vaults"][0]["services"][0]["spend"] = invalid;
        let err = TrustConfig::parse(raw.to_string().as_bytes()).expect_err("invalid spend");
        assert!(!err.contains("private-marker"));
    }
    let meter = parse(&config())
        .service("lab", "first")
        .expect("service")
        .spend
        .expect("meter");
    for invalid in [
        "{}",
        "[]",
        "null",
        r#"{"usage":[1,2]}"#,
        r#"{"usage":{"prompt_tokens":1}}"#,
        r#"{"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":1}}"#,
        r#"{"usage":{"input_tokens":1,"output_tokens":1,"prompt_tokens":1}}"#,
        r#"{"usage":{"input_tokens":1,"input_tokens":2,"output_tokens":1}}"#,
        r#"{"usage":{"input_tokens":1.5,"output_tokens":1}}"#,
        r#"{"usage":{"input_tokens":-1,"output_tokens":1}}"#,
        r#"{"usage":{"input_tokens":18446744073709551615,"output_tokens":1}}"#,
    ] {
        assert_eq!(meter.charge(invalid.as_bytes()), None);
    }
}

#[tokio::test]
async fn prices_accumulate_across_services_restart_and_exact_boundaries() {
    let state = temp_dir("spend");
    let c = open(&state, &config());
    let (id, token) = session(&c);
    let first = start(&c, &token, FIRST);
    let second = start(&c, &token, SECOND);
    assert!(c.fence(&first, "POST", "/"));
    let hold = reserve(&c, &first);
    assert!(
        c.register_dispatch(&second, "POST", "/", Some(u64::MAX))
            .is_none()
    );
    assert!(hold.finish(br#"{"usage":{"input_tokens":3,"output_tokens":1}}"#));
    assert!(reserve(&c, &second).finish(ONE));
    assert!(c.session(&id).expect("session").open);
    drop(c);
    let c = open(&state, &config());
    for _ in 0..2 {
        let call = start(&c, &token, FIRST);
        assert!(reserve(&c, &call).finish(ONE));
    }
    assert!(c.session(&id).expect("session").stopped);
    assert!(c.set_hours(&id, "operator", 1).is_err());
    let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
    assert_eq!(audit.matches("spend_alert").count(), 2);
    assert!(!audit.contains(&token));
}

#[tokio::test]
async fn a_session_only_cap_closes_windows_and_fences_an_earlier_permit() {
    let state = temp_dir("spend-window");
    let mut raw = config();
    let service = &mut raw["vaults"][0]["services"][0];
    service["permission"] = json!("approval");
    service["spend"] =
        json!({"input_micros_per_million":1000000, "output_micros_per_million":1000000});
    let c = open(&state, &raw);
    let (id, token) = session(&c);
    for _ in 0..2 {
        assert!(c.check_call(&token, "/", "POST", FIRST, "/").is_ok());
    }
    let Start::Hold(mut hold) = c.start_request(&token, "POST", FIRST, "/", "", b"{}") else {
        panic!("expected approval")
    };
    c.approve(
        &hold.approval_id,
        "operator",
        crate::console::ApproveMode::Window { minutes: 5 },
    )
    .expect("approve");
    let proof = hold.rx.try_recv().expect("reply").expect("approval");
    let approved = c
        .release_request(&hold.approval_id, proof)
        .ok()
        .expect("release");
    let window = start(&c, &token, FIRST);
    assert_eq!(c.windows().len(), 1);
    assert!(reserve(&c, &window).finish(ONE));
    assert!(c.windows().is_empty());
    assert!(c.session(&id).expect("session").stopped);
    assert!(!c.fence(&approved, "POST", "/"));
    let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
    assert_eq!(audit.matches("spend_alert").count(), 1);
    assert!(!audit.contains(&token));
}

#[tokio::test]
async fn failed_saves_and_crash_recovery_never_release_a_pending_budget() {
    let state = temp_dir("spend");
    let c = open(&state, &config());
    let (id, token) = session(&c);
    let call = start(&c, &token, FIRST);
    let tmp = state.join("sessions.tmp");
    std::fs::create_dir(&tmp).expect("block reservation");
    assert!(
        c.register_dispatch(&call, "POST", "/", Some(u64::MAX))
            .is_none()
    );
    std::fs::remove_dir(&tmp).expect("unblock");
    let hold = reserve(&c, &call);
    std::fs::create_dir(&tmp).expect("block settlement");
    assert!(!hold.finish(ONE));
    std::fs::remove_dir(&tmp).expect("unblock");
    assert!(!c.fence(&call, "POST", "/"));
    drop(c);
    let c = open(&state, &config());
    assert!(c.session(&id).expect("interrupted session").stopped);
    let (_, next) = session(&c);
    assert!(matches!(
        c.start_request(&next, "POST", FIRST, "/", "", b"{}"),
        Start::Stop(_)
    ));
    drop(c);
    let mut reset = config();
    reset["vaults"][0]["services"][0]["spend"]["reset"] = json!(1);
    let c = open(&state, &reset);
    let next_call = start(&c, &next, FIRST);
    assert!(reserve(&c, &next_call).finish(ONE));
    assert!(c.session(&id).expect("stopped session").stopped);
}

#[tokio::test]
async fn abandoned_dispatch_is_unknown_and_restore_cannot_clear_shared_spend() {
    let state = temp_dir("spend");
    let c = open(&state, &config());
    let (_, token) = session(&c);
    let dir = crate::safe_file::open_dir(&state).expect("source");
    let before = lock(&c.inner).sessions.shared_spend.clone();
    let call = start(&c, &token, FIRST);
    drop(reserve(&c, &call));
    drop(c);
    let trust = parse(&config());
    let c = open(&state, &config());
    Shared::restore(&mut lock(&c.inner).sessions.shared_spend, before.clone());
    let (_, token) = session(&c);
    assert!(matches!(
        c.start_request(&token, "POST", FIRST, "/", "", b"{}"),
        Start::Stop(_)
    ));
    let fresh = temp_dir("spend-restore");
    let target = crate::safe_file::open_dir(&fresh).expect("destination");
    SessionFile::snapshot(&dir)
        .expect("snapshot")
        .restore(&target, &trust)
        .expect("restore");
    let mut restored = Vec::new();
    Shared::restore(&mut restored, before);
    let mut inner = lock(&c.inner);
    inner.sessions.shared_spend = restored;
    let session = inner.sessions.find_token(&token).expect("session");
    let meter = trust
        .service("lab", "second")
        .expect("service")
        .spend
        .expect("meter");
    assert!(!inner.sessions.spend_available(session, "second", meter));
}
