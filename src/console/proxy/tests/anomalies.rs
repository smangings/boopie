use super::*;
use crate::push::{Deliver, Failure, FanOut, Priority, Push};
use serde_json::{Value, json};

const ALERTS: &str = r#"{"new_host":true,"requests_per_minute":1}"#;

fn detections(run: &Placements) -> Vec<Value> {
    audit_text(run)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit"))
        .flat_map(
            |mut line| match line["proxy_anomalies"]["detections"].take() {
                Value::Array(alerts) => alerts,
                _ => Vec::new(),
            },
        )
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
    run.console.flush_anomalies().await;
    let prompts = run.push.take();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].priority, Priority::High);
    assert!(detections(&run).is_empty());
    run.console
        .decide_approval(&pending.id, "operator", true)
        .expect("approve");
    let approved = held.await.expect("response");
    assert!(approved.starts_with("HTTP/1.1 200 "));
    run.console.flush_anomalies().await;
    let first = detections(&run);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["reason"], "new_host");
    let next = call_to(&run, "qry", "GET", "/lookup", "").await;
    let other = call_to(&run, "hdr", "GET", "/disconnect", "").await;
    assert!(other.starts_with("HTTP/1.1 502 "));
    run.console.flush_anomalies().await;
    // The failed upstream send itself has no ordinary response audit.
    run.console.set_hours(id, "operator", 2).expect("extend");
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
        assert!(event["unix"].as_u64().is_some());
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
    run.console.flush_anomalies().await;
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
    run.console.flush_anomalies().await;
    assert!(run.push.take().is_empty());
    call_to(&run, "hdr", "GET", "/", "").await;
    run.console.flush_anomalies().await;
    assert_eq!(run.push.take().len(), 1);
    assert_eq!(detections(&run)[2]["requests_per_minute"], 2);
}

// Stall the first notifier enqueue. Dropping the sender also releases
// the worker if the test fails.
struct Gate {
    entered: tokio::sync::Notify,
    release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    pushes: Recorder,
}

impl Notifier for Gate {
    fn send(&self, push: Push) {
        if let Some(resume) = self.release.lock().expect("gate").take() {
            self.entered.notify_one();
            let _ = resume.blocking_recv();
        }
        self.pushes.send(push);
    }
}

#[tokio::test]
async fn a_stalled_reporter_does_not_hold_responses_or_proxy_slots() {
    use crate::console::{anomalies::QUEUE_LEN, metrics::PROXY_LIMIT};
    use tokio::time::timeout;

    let (resume, release) = tokio::sync::oneshot::channel();
    let gate = Arc::new(Gate {
        entered: tokio::sync::Notify::new(),
        release: std::sync::Mutex::new(Some(release)),
        pushes: Recorder::default(),
    });
    let run = configured_placements(HEADER_VALUE, None, r#"{"new_host":true}"#, |opts| {
        opts.notifier = Some(gate.clone());
    })
    .await;
    // One distinct session per call, so each must generate an alert.
    let mut tokens = Vec::new();
    for _ in 0..PROXY_LIMIT + 8 {
        let (_, token) = run
            .console
            .create_session_with_token("private-label", "operator", "lab", &["hdr".into()], 1)
            .expect("session");
        tokens.push(token);
    }
    let deadline = Duration::from_secs(5);
    let before = audit_text(&run).lines().count();
    let first = timeout(deadline, call_to(&run, "hdr", "GET", "/clean", ""))
        .await
        .expect("first response");
    assert!(first.starts_with("HTTP/1.1 200 "));
    timeout(deadline, gate.entered.notified())
        .await
        .expect("worker started");
    for wave in tokens.chunks(8) {
        let mut calls = tokio::task::JoinSet::new();
        for token in wave {
            let request = request_to(&run, "hdr", "GET", "/clean", "").replace(&run.token, token);
            let proxy = run.proxy;
            calls.spawn(async move { raw(proxy, &request).await });
        }
        timeout(deadline, async {
            while let Some(reply) = calls.join_next().await {
                assert!(reply.expect("call").starts_with("HTTP/1.1 200 "));
            }
        })
        .await
        .expect("wave completed with reporting stopped");
    }
    let slots = timeout(
        deadline,
        run.console.proxy_slots.acquire_many(PROXY_LIMIT as u32),
    )
    .await
    .expect("all slots released")
    .expect("slots");
    drop(slots);
    let unrelated = format!(
        "GET {SESSION_ROUTE} HTTP/1.1\r\nProxy-Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
        run.token
    );
    let status = timeout(deadline, raw(run.proxy, &unrelated))
        .await
        .expect("session response");
    assert!(status.starts_with("HTTP/1.1 200 "));
    assert!(gate.pushes.take().is_empty());
    let stalled = audit_text(&run);
    assert_eq!(stalled.lines().count(), before + 1 + tokens.len());
    // Hold the actual audit write mutex. The worker must deliver all queued
    // pushes and account for losses without ever needing this lock.
    let (entered, locked) = tokio::sync::oneshot::channel();
    let (release, unlock) = tokio::sync::oneshot::channel();
    let writer = Arc::clone(&run.console.audit);
    let blocker = tokio::task::spawn_blocking(move || writer.stall_writes(entered, unlock));
    timeout(deadline, locked)
        .await
        .expect("lock timeout")
        .expect("lock");
    resume.send(()).expect("release");
    run.console.flush_anomalies().await;
    assert_eq!(audit_text(&run), stalled);
    release.send(()).expect("unlock");
    blocker.await.expect("write boundary");
    // A non-alerting call supplies the next ordinary record.
    let reply = timeout(deadline, call_to(&run, "hdr", "GET", "/clean", ""))
        .await
        .expect("unrelated response");
    assert!(reply.starts_with("HTTP/1.1 200 "));
    assert_eq!(detections(&run).len(), 1 + tokens.len());
    let pushes = gate.pushes.take();
    assert_eq!(pushes.len(), 1 + QUEUE_LEN);
    let audit = audit_text(&run);
    assert_eq!(audit.lines().count(), before + 2 + tokens.len());
    let mut lost = 0;
    for line in audit.lines().skip(before) {
        let record: Value = serde_json::from_str(line).expect("audit");
        assert_eq!(record["event"], "proxy_forward");
        assert_eq!(record["path"], "/clean");
        lost += record["proxy_anomalies"]["dropped_push_batches"]
            .as_u64()
            .unwrap_or(0);
    }
    assert_eq!(lost as usize, tokens.len() - QUEUE_LEN);
    assert_eq!(
        crate::audit::verify_command(std::iter::once(run.state.clone().into_os_string())),
        std::process::ExitCode::SUCCESS
    );
    let shown = format!("{pushes:?}{audit}{reply}{status}");
    assert!(!shown.contains(HEADER_VALUE) && !shown.contains(&run.token));
    assert!(tokens.iter().all(|token| !shown.contains(token.as_str())));
    let recovered = call_to(&run, "qry", "GET", "/", "").await;
    assert!(recovered.starts_with("HTTP/1.1 200 "));
    run.console.flush_anomalies().await;
    assert_eq!(gate.pushes.take().len(), 1);
    assert_eq!(detections(&run).len(), 2 + tokens.len());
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
        let run = configured_placements(HEADER_VALUE, None, r#"{"new_host":true}"#, |opts| {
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
        let reply = call_to(&run, "hdr", "GET", "/clean", "").await;
        assert!(reply.starts_with("HTTP/1.1 200 "));
        if enabled {
            let line = tokio::time::timeout(Duration::from_secs(2), logs.recv())
                .await
                .expect("delivery attempted")
                .expect("log");
            assert_eq!(line, "push failed: test cannot connect");
            assert!(!line.contains(HEADER_VALUE) && !line.contains(&run.token));
        }
        run.console.flush_anomalies().await;
        let before = audit_text(&run);
        run.console.housekeeping();
        assert_eq!(audit_text(&run), before);
        assert!(detections(&run).is_empty());
        let reply = call_to(&run, "hdr", "GET", "/clean", "").await;
        assert!(reply.starts_with("HTTP/1.1 200 "));
        assert_eq!(detections(&run).len(), 1);
        assert_eq!(detections(&run)[0]["reason"], "new_host");
        assert!(!audit_text(&run).contains("cannot connect"));
    }
}
