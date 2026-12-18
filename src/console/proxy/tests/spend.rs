use super::*;
use serde_json::{Value, json};
use tokio::time::timeout;

async fn metered() -> (Placements, TcpListener) {
    let mut run = placements().await;
    let upstream = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("listener");
    let addr = upstream.local_addr().expect("address");
    run.ports.insert("hdr", addr.port());
    let path = run.state.join("trust.json");
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("trust file")).expect("config");
    let vault = &mut config["vaults"][0];
    vault["session_spend"] = json!({"tokens": 20});
    let service = &mut vault["services"][0];
    service["host"] = json!(addr.to_string());
    service["spend"] = json!({"shared":{"tokens":10}});
    service["rules"] = json!([{"name":"ask", "path":"/ask", "action":"approval"}]);
    std::fs::write(path, config.to_string()).expect("trust file");
    run.console.reload("operator").expect("enable spend");
    (run, upstream)
}

fn request(run: &Placements, reverse: bool, path: &str, data: &str) -> String {
    let extra = format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\n",
        data.len()
    );
    let make = if reverse { reverse_request } else { request_to };
    make(run, "hdr", "POST", path, &extra) + data
}

async fn accept(upstream: &TcpListener) -> TcpStream {
    let (mut sock, _) = timeout(Duration::from_secs(5), upstream.accept())
        .await
        .expect("timeout")
        .expect("upstream");
    let request = read_headers(&mut sock).await.ok().expect("headers");
    let text = String::from_utf8_lossy(&request);
    assert!(text.contains(HEADER_VALUE) && !text.contains("proxy-authorization"));
    let rest = request[header_end(&request).expect("header end")..].to_vec();
    read_body(&mut sock, rest, Some(2)).await.expect("body");
    sock
}

async fn reply(mut sock: TcpStream, data: &str) {
    let msg = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
        data.len()
    );
    sock.write_all(msg.as_bytes()).await.expect("response");
}

#[tokio::test]
async fn both_routes_settle_before_delivery_and_block_pending_approvals_and_new_sessions() {
    let (run, upstream) = metered().await;
    let proxy = run.proxy;
    let id = run.console.sessions().0[0].id.clone();
    let other = run
        .console
        .create_session_with_token(
            "second",
            "operator",
            "lab",
            &["hdr".into(), "plain".into()],
            1,
        )
        .expect("other session");
    let other_request = |path| request(&run, false, path, "{}").replace(&run.token, &other.1);
    let ask = other_request("/ask");
    let pending = tokio::spawn(async move { raw(proxy, &ask).await });
    let approval = waiting_approval(&run.console).await;
    let mut visible = String::new();
    for (reverse, n) in [(false, 8), (true, 1), (true, 2)] {
        let call = request(&run, reverse, "/", "{}");
        let client = tokio::spawn(async move { raw(proxy, &call).await });
        let sock = accept(&upstream).await;
        // An in-flight service hold fences another session before key lookup.
        let calls = run.store.calls.lock().expect("calls").len();
        let denied = raw(proxy, &other_request("/")).await;
        assert!(denied.starts_with("HTTP/1.1 403 "));
        assert_eq!(run.store.calls.lock().expect("calls").len(), calls);
        let json = json!({"usage":{"prompt_tokens":n,"completion_tokens":0,"total_tokens":n},"text":"response-marker", "key":HEADER_VALUE});
        reply(sock, &json.to_string()).await;
        let response = client.await.expect("client");
        assert!(response.starts_with("HTTP/1.1 200 ") && response.contains("[redacted]"));
        assert!(!response.contains(HEADER_VALUE));
        visible.push_str(&denied);
        run.console.reload("operator").expect("reload");
    }
    assert!(pending.await.expect("pending").starts_with("HTTP/1.1 403 "));
    assert!(
        run.console
            .decide_approval(&approval.id, "operator", true)
            .is_err()
    );
    assert!(run.console.session(&id).expect("session").stopped);
    assert!(run.console.session(&other.0).expect("other session").open);
    assert!(
        raw(proxy, &other_request("/ask"))
            .await
            .starts_with("HTTP/1.1 403 ")
    );
    let plain = request_to(&run, "plain", "GET", "/clean", "").replace(&run.token, &other.1);
    assert!(raw(proxy, &plain).await.starts_with("HTTP/1.1 200 "));
    run.console.flush_anomalies().await;
    let pushes = run.push.take();
    assert_eq!(pushes.len(), 3); // prompt, warning, cap (no repeat at 90%)
    assert!(pushes[1].body.contains("80%") && pushes[2].body.contains("reached its cap"));
    visible.push_str(&format!(
        "{pushes:?}{}{}{}{}",
        audit_text(&run),
        admin_page(&run.console, &format!("/sessions/{id}")).await,
        admin_page(&run.console, "/activity").await,
        std::fs::read_to_string(run.state.join("sessions.json")).expect("state")
    ));
    for private in [&run.token[..], &other.1, HEADER_VALUE, "response-marker"] {
        assert!(!visible.contains(private));
    }
}

#[tokio::test]
async fn unsupported_calls_never_fetch_and_unaccountable_responses_are_not_forwarded() {
    let (run, upstream) = metered().await;
    for data in [
        "[]",
        "bad",
        r#"{"stream":true}"#,
        r#"{"stream":true,"stream":false}"#,
    ] {
        let response = raw(run.proxy, &request(&run, true, "/ask", data)).await;
        assert!(response.starts_with("HTTP/1.1 400 "));
    }
    assert!(run.store.calls.lock().expect("calls").is_empty() && run.push.take().is_empty());
    let call = request(&run, false, "/", "{}");
    let data = json!({"usage":{"input_tokens":HEADER_VALUE,"output_tokens":1},"text":"private-output", "echo":run.token});
    // Exercise the actual connection log boundary rather than inspecting
    // the fixed client-facing error alone.
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("proxy");
    let (response, log, ()) = tokio::join!(
        raw(listener.local_addr().expect("address"), &call),
        async {
            let (sock, _) = listener.accept().await.expect("client");
            handle(&run.console, sock)
                .await
                .err()
                .map(|err| log_line(&err))
        },
        async { reply(accept(&upstream).await, &data.to_string()).await }
    );
    assert!(log.is_none());
    assert!(response.starts_with("HTTP/1.1 502 "));
    assert!(raw(run.proxy, &call).await.starts_with("HTTP/1.1 403 "));
    run.console.flush_anomalies().await;
    let visible = format!(
        "{response}{}{:?}{}{}",
        audit_text(&run),
        run.push.take(),
        admin_page(&run.console, "/sessions").await,
        admin_page(&run.console, "/activity").await
    );
    for private in [&run.token[..], HEADER_VALUE, "private-output"] {
        assert!(!visible.contains(private));
    }
}

#[tokio::test]
async fn client_disconnect_cannot_discard_the_charge() {
    let (run, upstream) = metered().await;
    let mut client = TcpStream::connect(run.proxy).await.expect("proxy");
    client
        .write_all(request(&run, false, "/", "{}").as_bytes())
        .await
        .expect("send request");
    let sock = accept(&upstream).await;
    drop(client);
    reply(sock, r#"{"usage":{"input_tokens":10,"output_tokens":0}}"#).await;
    timeout(Duration::from_secs(5), async {
        while !audit_text(&run).contains("spend_alert") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("settlement");
    assert!(run.console.sessions().0.is_empty());
    assert!(audit_text(&run).contains(r#""reason":"cap""#));
}
