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
    let mut opts = OpenOpts::new("https://example.com", "proxy");
    let path = dir.join("trust.json");
    std::fs::write(&path, config.to_string()).expect("trust file");
    opts.config_path = Some(path);
    Console::open(parse(config), dir, &creds, opts).expect("open console")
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

#[tokio::test]
async fn machine_revocation_before_send_releases_the_shared_reservation() {
    let c = open(&temp_dir("spend-revoke"), &config());
    let services = vec!["first".into()];
    let key = c
        .create_machine("operator", "worker", "lab".into(), services.clone(), 1, 1)
        .expect("key");
    let token = c.machine_session(&key, &services, 1).expect("machine");
    let call = start(&c, &token, FIRST);
    let registered = c
        .register_dispatch(&call, "POST", "/", Some(u64::MAX))
        .expect("reserved");
    let id = c.machines()[0].id.clone();
    let revoke = c.change_machine("operator", &id, "revoke");
    tokio::pin!(revoke);
    tokio::select! {
        biased;
        _ = &mut revoke => panic!("dispatch not tracked"),
        _ = std::future::ready(()) => {}
    }
    assert!(registered.before_send().is_none());
    revoke.await.expect("drained");
    let (_, other) = session(&c);
    assert!(reserve(&c, &start(&c, &other, FIRST)).finish(ONE));
}

#[tokio::test]
async fn machine_file_and_command_sessions_require_shared_metering_even_after_reload() {
    use crate::session_client::RunScope;
    let state = temp_dir("machine-shared");
    let mut raw = config();
    let c = open(&state, &raw);
    let services = vec!["first".to_string()];
    let key = c
        .create_machine("operator", "worker", "lab".into(), services.clone(), 1, 1)
        .expect("key");
    let token = c.machine_session(&key, &services, 1).expect("issued");
    let call = start(&c, &token, FIRST);
    raw["vaults"][0]["services"][0]["spend"]
        .as_object_mut()
        .expect("meter")
        .remove("shared");
    std::fs::write(state.join("trust.json"), raw.to_string()).expect("trust");
    c.reload("operator").expect("reload");
    assert!(!c.fence(&call, "POST", "/"));
    assert!(matches!(
        c.start_request(&token, "POST", FIRST, "/", "", b"{}"),
        Start::Stop(_)
    ));
    assert!(c.machine_session(&key, &services, 1).is_err());
    assert!(c.run_session(&key, RunScope::Services(services)).is_err());
    let (_, human) = session(&c);
    assert!(reserve(&c, &start(&c, &human, FIRST)).finish(ONE));
}

#[tokio::test]
async fn recovery_is_single_use_and_keeps_known_shared_totals() {
    let state = temp_dir("recover-shared");
    let mut raw = config();
    raw["vaults"][0]["services"][0]["spend"]["shared"]["tokens"] = json!(2);
    let c = open(&state, &raw);
    let reload = |recover| {
        let mut next = raw.clone();
        next["vaults"][0]["services"][0]["spend"]["recover"] = json!(recover);
        std::fs::write(state.join("trust.json"), next.to_string()).expect("trust");
        c.reload("operator")
    };
    let (_, token) = session(&c);
    assert!(reserve(&c, &start(&c, &token, FIRST)).finish(ONE));
    let pending = start(&c, &token, FIRST);
    let hold = reserve(&c, &pending);
    assert!(reload(1).is_err());
    drop(hold);
    reload(1).expect("acknowledge");
    let (_, token) = session(&c);
    drop(reserve(&c, &start(&c, &token, FIRST)));
    reload(1).expect("unchanged");
    let (_, token) = session(&c);
    assert!(matches!(
        c.start_request(&token, "POST", FIRST, "/", "", b"{}"),
        Start::Stop(_)
    ));
    assert!(reload(0).is_err());
    reload(2).expect("acknowledge again");
    assert!(reserve(&c, &start(&c, &token, FIRST)).finish(ONE));
    assert!(reload(3).is_err());
    let (_, token) = session(&c);
    assert!(matches!(
        c.start_request(&token, "POST", FIRST, "/", "", b"{}"),
        Start::Stop(_)
    ));
}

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
    for (field, value) in [
        ("cache_read_micros_per_million", json!(0)),
        ("cache_creation_micros_per_million", Value::Null),
        ("cache_read_micros_per_million", json!("private-marker")),
    ] {
        let mut raw = config();
        raw["vaults"][0]["services"][0]["spend"][field] = value;
        let err = TrustConfig::parse(raw.to_string().as_bytes()).expect_err("bad cache rate");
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
        r#"{"usage":{"input_tokens":1,"output_tokens":1,"cache_read_input_tokens":null}}"#,
        r#"{"usage":{"input_tokens":1,"output_tokens":1,"cache_creation_input_tokens":-1}}"#,
        r#"{"usage":{"input_tokens":1,"output_tokens":1,"cache_read_input_tokens":98,"total_tokens":2}}"#,
        r#"{"usage":{"input_tokens":1,"output_tokens":1,"cache_creation_input_tokens":18446744073709551615}}"#,
        r#"{"usage":{"prompt_tokens":1,"completion_tokens":1,"cache_read_input_tokens":1}}"#,
    ] {
        assert_eq!(meter.charge(invalid.as_bytes()), None);
    }
}

const CACHED: &[u8] =
    br#"{"usage":{"input_tokens":1,"output_tokens":1,"cache_read_input_tokens":98}}"#;

#[tokio::test]
async fn cached_reads_exhaust_token_only_budgets_even_without_prices_or_total() {
    let mut raw = config();
    raw["vaults"][0]["session_spend"] = json!({"tokens":100});
    raw["vaults"][0]["services"][0]["spend"] = json!({"shared":{"tokens":100}});
    let state = temp_dir("cached-reads");
    let c = open(&state, &raw);
    let (id, token) = session(&c);
    let call = start(&c, &token, FIRST);
    assert!(reserve(&c, &call).finish(CACHED));
    assert!(c.session(&id).expect("session").stopped);
    let (_, other) = session(&c);
    for bearer in [token, other] {
        assert!(matches!(
            c.start_request(&bearer, "POST", FIRST, "/", "", b"{}"),
            Start::Stop(_)
        ));
    }
    let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
    assert_eq!(audit.matches(r#""reason":"cap""#).count(), 2);
}

#[tokio::test]
async fn additive_cache_components_use_dispatch_prices_and_ignore_inclusive_breakdowns() {
    let state = temp_dir("cache-prices");
    let mut raw = config();
    let spend = &mut raw["vaults"][0]["services"][0]["spend"];
    spend["cache_read_micros_per_million"] = json!(50_000);
    spend["cache_creation_micros_per_million"] = json!(400_000);
    let c = open(&state, &raw);
    let (id, token) = session(&c);
    let call = start(&c, &token, FIRST);
    let hold = reserve(&c, &call);
    raw["vaults"][0]["services"][0]["spend"]["cache_creation_micros_per_million"] = json!(900_000);
    std::fs::write(state.join("trust.json"), raw.to_string()).expect("new prices");
    c.reload("operator").expect("reload");
    // 100k + 200k + 2 * 50k + 400k = 800k picos, exactly 80%.
    assert!(hold.finish(br#"{"usage":{"input_tokens":1,"output_tokens":1,"cache_read_input_tokens":2,"cache_creation_input_tokens":1,"cache_creation":{"ephemeral_5m_input_tokens":1},"total_tokens":5}}"#));
    assert!(c.session(&id).expect("session").open);
    let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
    assert!(audit.contains(r#""reason":"warning""#));
    let call = start(&c, &token, FIRST);
    assert!(
        reserve(&c, &call).finish(
            br#"{"usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":4}}"#
        )
    );
    assert!(c.session(&id).expect("session").stopped);

    let meter = parse(&raw)
        .service("lab", "first")
        .expect("service")
        .spend
        .expect("meter");
    for data in [
        r#"{"usage":{"input_tokens":4,"output_tokens":1,"input_tokens_details":{"cached_tokens":3},"total_tokens":5}}"#,
        r#"{"usage":{"prompt_tokens":4,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":3},"total_tokens":5}}"#,
    ] {
        assert_eq!(
            meter.charge(data.as_bytes()),
            Some(Charge {
                tokens: 5,
                picos: Some(600_000)
            })
        );
    }
}

#[tokio::test]
async fn missing_cache_prices_fail_closed_for_retained_session_and_shared_cost_caps() {
    let state = temp_dir("missing-cache-rate");
    let mut raw = config();
    let c = open(&state, &raw);
    let (id, token) = session(&c);
    raw["vaults"][0]["session_spend"] = json!({"tokens":100});
    raw["vaults"][0]["services"][1]["spend"]["shared"] = json!({"cost_micros":5});
    raw["vaults"][0]["services"][1]["spend"]["reset"] = json!(1);
    std::fs::write(state.join("trust.json"), raw.to_string()).expect("new defaults");
    c.reload("operator").expect("reload");
    let call = start(&c, &token, FIRST);
    let write =
        br#"{"usage":{"input_tokens":0,"output_tokens":0,"cache_creation_input_tokens":1}}"#;
    assert!(!reserve(&c, &call).finish(write));
    assert!(c.session(&id).expect("retained session").stopped);
    // Only the affected cost budget is unknown. The shared token budget
    // still accounts for the write, and a token-only caller can use it.
    let (_, next) = session(&c);
    let call = start(&c, &next, FIRST);
    assert!(reserve(&c, &call).finish(write));
    let call = start(&c, &next, SECOND);
    assert!(
        !reserve(&c, &call).finish(
            br#"{"usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":1}}"#
        )
    );
    let (_, another) = session(&c);
    assert!(matches!(
        c.start_request(&another, "POST", SECOND, "/", "", b"{}"),
        Start::Stop(_)
    ));
    let call = start(&c, &another, FIRST);
    assert!(
        reserve(&c, &call).finish(
            br#"{"usage":{"input_tokens":98,"output_tokens":0,"cache_read_input_tokens":0}}"#
        )
    );
    assert!(!c.fence(&call, "POST", "/"));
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
