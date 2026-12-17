use super::*;
use crate::push::{Deliver, Failure, FanOut, Priority, Push};
use serde_json::{Value, json};

const ALERTS: &str = r#"{"new_host":true,"requests_per_minute":1}"#;

fn detections(run: &Placements) -> Vec<Value> {
    audit_text(run)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit"))
        .filter(|line| line["event"] == "proxy_anomaly")
        .collect()
}

#[tokio::test]
async fn only_dispatched_calls_count_and_reports_contain_no_request_data() {
    let run = configured_placements(HEADER_VALUE, None, ALERTS, |_| {}).await;
    let host = run
        .console
        .config()
        .service("lab", "qry")
        .expect("service")
        .host
        .clone();
    assert!(
        run.console
            .check_call(&run.token, CHECK_ROUTE, "GET", &host, "/lookup")
            .is_ok()
    );
    let id = &run.console.sessions().0[0].id;
    run.console
        .remove_services(id, "operator", &["plain".into()])
        .expect("remove");
    let denied = call_to(&run, "plain", "GET", "/", "").await;
    assert!(denied.starts_with("HTTP/1.1 403 "));
    let failed = call_to(&run, "bad", "GET", "/", "").await;
    assert!(failed.starts_with("HTTP/1.1 502 "));
    let request = reverse_request(
        &run,
        "qry",
        "POST",
        "/lookup?api_key=client-copy",
        "Content-Length: 0\r\n",
    );
    let proxy = run.proxy;
    let held = tokio::spawn(async move { raw(proxy, &request).await });
    let pending = waiting_approval(&run.console).await;
    let prompts = run.push.take();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].priority, Priority::High);
    assert!(detections(&run).is_empty());
    run.console
        .decide_approval(&pending.id, "operator", true)
        .expect("approve");
    let approved = held.await.expect("response");
    assert!(approved.starts_with("HTTP/1.1 200 "));
    let first = detections(&run);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["reason"], "new_host");
    let next = call_to(&run, "qry", "GET", "/lookup", "").await;
    let other = call_to(&run, "hdr", "GET", "/disconnect", "").await;
    assert!(other.starts_with("HTTP/1.1 502 "));
    let events = detections(&run);
    assert_eq!(events.len(), 3);
    assert_eq!(events[1]["reason"], "volume_spike");
    assert_eq!(events[1]["requests_per_minute"], 1);
    assert_eq!(events[2]["reason"], "new_host");
    assert_eq!(events[2]["service"], "hdr");
    let pushes = run.push.take();
    assert_eq!(pushes.len(), 3);
    for (event, push) in events.iter().zip(&pushes) {
        assert_eq!(event["session"], pending.session_id);
        assert_eq!(event["vault"], "lab");
        assert_eq!(push.priority, Priority::Default);
        assert!(push.click.is_none());
        assert!(push.body.contains(&pending.session_id));
        for private in [
            &host,
            "agent",
            "/lookup",
            "/disconnect",
            "client-copy",
            "HDR_KEY",
            "QRY_KEY",
        ] {
            assert!(!push.body.contains(private));
            assert!(!event.to_string().contains(private));
        }
    }
    let page = admin_page(&run.console, &format!("/approvals/{}", pending.id)).await;
    let shown = format!(
        "{page}{approved}{failed}{denied}{next}{other}{prompts:?}{pushes:?}{}",
        audit_text(&run)
    );
    for private in [&run.token, HEADER_VALUE, QUERY_VALUE, "store-bad-value"] {
        assert!(!shown.contains(private));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_share_one_crossing_and_reload_only_resets_changed_checks() {
    let run = configured_placements(HEADER_VALUE, None, ALERTS, |_| {}).await;
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let request = request_to(&run, "hdr", "GET", "/", "");
        let proxy = run.proxy;
        calls.spawn(async move { raw(proxy, &request).await });
    }
    while let Some(reply) = calls.join_next().await {
        assert!(reply.expect("reply").starts_with("HTTP/1.1 200 "));
    }
    assert_eq!(run.push.take().len(), 2);
    let path = run.state.join("trust.json");
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("config");
    let reload = |config: &Value| {
        std::fs::write(&path, config.to_string()).expect("write");
        run.console.reload("operator")
    };
    let mut bad = config.clone();
    bad["vaults"][0]["anomalies"]["new_host"] = json!("private-marker");
    let error = reload(&bad).expect_err("invalid reload");
    assert!(!error.message().contains("private-marker"));
    assert!(!audit_text(&run).contains("private-marker"));
    call_to(&run, "hdr", "GET", "/", "").await;
    reload(&config).expect("unchanged");
    call_to(&run, "hdr", "GET", "/", "").await;
    config["vaults"][0]["anomalies"]["requests_per_minute"] = json!(2);
    reload(&config).expect("new threshold");
    for _ in 0..2 {
        call_to(&run, "hdr", "GET", "/", "").await;
    }
    assert!(run.push.take().is_empty());
    call_to(&run, "hdr", "GET", "/", "").await;
    assert_eq!(run.push.take().len(), 1);
    assert_eq!(detections(&run)[2]["requests_per_minute"], 2);
}

struct Unavailable;

#[async_trait::async_trait]
impl Deliver for Unavailable {
    fn name(&self) -> &'static str {
        "test"
    }
    async fn deliver(&self, _: &Push) -> Result<(), Failure> {
        Err(Failure::Connect)
    }
}

#[tokio::test]
async fn detection_does_not_depend_on_delivery() {
    for enabled in [false, true] {
        let (tx, mut logs) = tokio::sync::mpsc::unbounded_channel();
        let run = configured_placements(HEADER_VALUE, None, ALERTS, |opts| {
            opts.notifier = enabled.then(|| {
                Arc::new(FanOut::with_log(
                    vec![Arc::new(Unavailable)],
                    Arc::new(move |line| {
                        tx.send(line.to_owned()).expect("record log");
                    }),
                )) as Arc<dyn Notifier>
            });
        })
        .await;
        let reply = call_to(&run, "hdr", "GET", "/", "").await;
        assert!(reply.starts_with("HTTP/1.1 200 "));
        if enabled {
            let line = tokio::time::timeout(Duration::from_secs(2), logs.recv())
                .await
                .expect("delivery attempted")
                .expect("log");
            assert_eq!(line, "push failed: test cannot connect");
            assert!(!line.contains(HEADER_VALUE) && !line.contains(&run.token));
        }
        assert_eq!(detections(&run).len(), 1);
        assert_eq!(detections(&run)[0]["reason"], "new_host");
        assert!(!audit_text(&run).contains("cannot connect"));
    }
}
