//! Built-in tools against a disposable HTTP API, through the real gateway.

use super::*;

fn examples() -> Vec<&'static str> {
    include_str!("../../../../../docs/mcp.md")
        .split_once("## Use an HTTP API without proxy settings")
        .expect("built-in guide")
        .1
        .split("```json\n")
        .skip(1)
        .map(|s| s.split_once("```").expect("closing fence").0.trim())
        .collect()
}

fn invoke(name: &str, args: Value) -> String {
    json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":name,"arguments":args}})
        .to_string()
}

fn target(method: &str) -> Value {
    json!({"service":"up","method":method,"path":"/items"})
}

fn builtin(token: &str, sid: &str, payload: &str) -> String {
    rpc(token, sid, payload).replacen("/mcp/up", "/mcp", 1)
}

fn result(reply: &str) -> Value {
    let rpc: Value =
        serde_json::from_str(reply.split_once("\r\n\r\n").expect("HTTP body").1).expect("RPC");
    serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().expect("text"))
        .expect("tool result")
}

impl Gateway {
    async fn http(wait: Duration, change: impl FnOnce(&mut Value)) -> Self {
        let mut run = running(wait).await;
        let upstream = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("HTTP upstream");
        let addr = upstream.local_addr().expect("upstream address");
        let mut trust: Value = serde_json::from_str(examples()[0]).expect("trust JSON");
        TrustConfig::parse(trust.to_string().as_bytes()).expect("HTTP handbook example");
        let services = trust["vaults"][0]["services"]
            .as_array_mut()
            .expect("services");
        services[0]["scheme"] = json!("http");
        services[0]["host"] = json!(addr.to_string());
        let mut other = services[0].clone();
        other["name"] = json!("other");
        other["host"] = json!(
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, run.port)).to_string()
        );
        services.push(other);
        let mut hosted = config()["vaults"][0]["services"][0].clone();
        hosted["name"] = json!("hosted");
        services.push(hosted);
        change(&mut trust);
        std::fs::write(run.state.join("trust.json"), trust.to_string()).expect("write trust");
        run.console.reload(APPROVER).expect("reload");
        run.port = addr.port();
        Self {
            run,
            upstream,
            sid: String::new(),
            route: "/mcp",
        }
    }

    fn add(&self, name: &str) {
        self.run
            .console
            .add_services(&self.run.id, APPROVER, &[name.into()])
            .expect("add service");
    }

    async fn answer(&self, method: &str, status: u16, ty: &str, data: &str) -> String {
        let (mut sock, _) = timeout(Duration::from_secs(3), self.upstream.accept())
            .await
            .expect("HTTP request")
            .expect("accept");
        let mut buf = read_headers(&mut sock).await.ok().expect("headers");
        let rest = buf.split_off(header_end(&buf).expect("end"));
        let head = String::from_utf8(buf).expect("encoding");
        assert!(head.starts_with(&format!("{method} /items HTTP/1.1\r\n")));
        assert!(head.contains(&format!("authorization: Bearer {KEY}\r\n")));
        assert!(!head.contains(&self.run.token) && !head.contains(&self.sid));
        assert!(!head.contains("mcp-") && !head.contains("x-from-agent"));
        let length = head
            .lines()
            .find_map(|s| s.strip_prefix("content-length: ")?.parse().ok());
        let body = read_body(&mut sock, rest, length).await.expect("body");
        let headers = [
            ("content-type".into(), ty.into()),
            ("x-private".into(), KEY.into()),
            ("location".into(), "/hidden".into()),
        ];
        write_response(&mut sock, status, "Reply", &headers, data.as_bytes())
            .await
            .expect("send response");
        String::from_utf8(body).expect("UTF-8")
    }
}

#[tokio::test]
async fn discovery_and_preview_do_not_trigger_an_http_canary_but_call_does() {
    let mut g = Gateway::http(Duration::from_secs(5), |trust| {
        let service = &mut trust["vaults"][0]["services"][1];
        service
            .as_object_mut()
            .expect("service")
            .remove("credential");
        service["canary"] = json!("alert");
    })
    .await;
    g.add("other");
    g.connect().await;
    let listing = g.exchange(&invoke("services", json!({})), 200).await;
    assert!(listing.contains("other") && !listing.contains("canary"));
    let mut args = target("GET");
    args["service"] = json!("other");
    let preview = g.exchange(&invoke("check", args.clone()), 200).await;
    assert_eq!(result(&preview)["outcome"], "allow");
    assert!(g.run.push.take().is_empty());
    let refused = g.exchange(&invoke("call", args), 403).await;
    assert!(!refused.contains("canary"));
    assert_eq!(g.run.push.take().len(), 1);
    assert_eq!(g.run.hits.load(Ordering::SeqCst), 0);
    g.quiet().await;
    let audit = std::fs::read_to_string(g.run.state.join("audit.log")).expect("audit");
    assert_eq!(audit.matches(r#""event":"canary""#).count(), 1);
}

#[tokio::test]
async fn requested_window_does_not_approve_an_mcp_call() {
    let mut g = Gateway::http(Duration::from_secs(5), |_| {}).await;
    let window = crate::agent_api::ElevationRequest {
        service: "up".into(),
        tool: Some("write".into()),
        minutes: 5,
        reason: "Review inventory".into(),
    };
    let mut wait = g
        .run
        .console
        .request_window(&g.run.token, window)
        .unwrap_or_else(|stop| panic!("{}", stop.message));
    g.run
        .console
        .approve_requested(&wait.id, APPROVER)
        .expect("window");
    assert!(wait.rx.try_recv().expect("answer").is_some());
    g.run.push.take();
    g.connect().await;
    let preview = g.exchange(&invoke("check", target("POST")), 200).await;
    assert_eq!(result(&preview)["outcome"], "approval");
    let send = g.send(&invoke("call", target("POST")));
    let prompt = waiting_approval(&g.run.console).await;
    assert!(!prompt.standing);
    g.run.console.deny(&prompt.id, APPROVER).expect("deny");
    g.reply(send, 403).await;
    g.quiet().await;
}

#[tokio::test]
async fn handbook_tools_are_local_until_the_exact_http_call_is_permitted() {
    let mut g = Gateway::http(Duration::from_secs(5), |_| {}).await;
    g.add("hosted");
    g.connect().await;
    let list = g.exchange(LIST, 200).await;
    let json: Value =
        serde_json::from_str(list.split_once("\r\n\r\n").expect("body").1).expect("RPC");
    let tools = json["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 3);
    for (schema, name) in tools.iter().zip(["services", "check", "call"]) {
        assert_eq!(schema["name"], name);
        assert_eq!(schema["inputSchema"]["additionalProperties"], false);
    }
    let examples = examples();
    let services = g.exchange(examples[1], 200).await;
    for hidden in [
        "hosted",
        "other",
        "host",
        "up.token",
        "authorization",
        "credential",
        "value_file",
    ] {
        assert!(!services.contains(hidden));
    }
    assert_eq!(
        result(&services)["services"][0]["tools"][1]["permission"],
        "approval"
    );
    assert_eq!(
        result(&g.exchange(examples[2], 200).await)["outcome"],
        "allow"
    );
    for (method, outcome) in [("POST", "approval"), ("DELETE", "deny")] {
        assert_eq!(
            result(&g.exchange(&invoke("check", target(method)), 200).await)["outcome"],
            outcome
        );
    }
    g.exchange(&invoke("call", target("DELETE")), 403).await;
    assert!(g.run.push.take().is_empty());
    g.quiet().await;
    let read = g.send(examples[3]);
    assert!(
        g.answer("GET", 200, "application/json; charset=utf-8", "[]")
            .await
            .is_empty()
    );
    let reply = g.reply(read, 200).await;
    assert!(!reply.contains("location") && !reply.contains("/hidden"));
    assert_eq!(result(&reply), json!({"status":200,"body":[]}));
    let payload = json!({"action":"test","password":ARG});
    let mut write = target("POST");
    write["path"] = json!("/%69tems");
    write["body"] = payload.clone();
    let request = invoke("call", write);
    for allow in [false, true] {
        let task = g.send(&request);
        let prompt = waiting_approval(&g.run.console).await;
        assert_eq!(prompt.method, "POST");
        assert_eq!(prompt.path, "/items");
        assert_eq!(prompt.tool.as_deref(), Some("write"));
        assert_eq!(
            prompt.body_sha256,
            crate::console::body_sha256(payload.to_string().as_bytes())
        );
        assert!(!prompt.standing);
        let page = admin_page(&g.run.console, &format!("/approvals/{}", prompt.id)).await;
        assert!(page.contains("MCP HTTP call"));
        g.clean(&page);
        g.clean(&g.run.push.take().pop().expect("push").body);
        g.quiet().await;
        g.run
            .console
            .decide_approval(&prompt.id, APPROVER, allow)
            .expect("decision");
        if allow {
            assert_eq!(
                g.answer("POST", 201, "text/plain", "done").await,
                payload.to_string()
            );
            assert_eq!(
                result(&g.reply(task, 200).await),
                json!({"status":201,"body":"done"})
            );
        } else {
            g.reply(task, 403).await;
        }
    }
    g.check_audit();
}

#[tokio::test]
async fn connection_consent_cannot_expand_or_move_between_sessions_or_routes() {
    let mut g = Gateway::http(Duration::from_secs(5), |_| {}).await;
    g.add("hosted");
    let init = g.send(INIT);
    let prompt = waiting_approval(&g.run.console).await;
    g.add("other");
    g.run
        .console
        .decide_approval(&prompt.id, APPROVER, true)
        .expect("approve stale scope");
    assert!(!g.reply(init, 403).await.contains("mcp-session-id"));
    g.run
        .console
        .remove_services(&g.run.id, APPROVER, &["other".into()])
        .expect("remove other");
    g.connect().await;
    g.add("other");
    assert!(!g.exchange(examples()[1], 200).await.contains("other"));
    for name in ["hosted", "other", "unknown"] {
        for tool in ["check", "call"] {
            g.exchange(
                &invoke(tool, json!({"service":name,"method":"GET","path":"/items"})),
                403,
            )
            .await;
        }
    }
    let (_, token) = g
        .run
        .console
        .create_session_with_token("second", APPROVER, "lab", &["up".into()], 1)
        .expect("second session");
    for payload in &examples()[1..] {
        let response = raw(g.run.proxy, &builtin(&token, &g.sid, payload)).await;
        assert!(response.starts_with("HTTP/1.1 404 ") && !response.contains(token.as_str()));
        g.clean(&response);
    }
    let http = g.sid.clone();
    g.route = "/mcp/hosted";
    g.exchange(LIST, 404).await;
    g.sid.clear();
    g.connect().await;
    g.route = "/mcp";
    g.exchange(LIST, 404).await;
    g.sid = http;
    g.run
        .console
        .grant(
            &g.run.id,
            APPROVER,
            "up",
            Some("read".into()),
            Permission::Never,
        )
        .expect("deny reads");
    assert_eq!(
        result(&g.exchange(examples()[1], 200).await)["services"][0]["tools"][0]["permission"],
        "never"
    );
    g.exchange(examples()[3], 403).await;
    let held = g.send(&invoke("call", target("POST")));
    waiting_approval(&g.run.console).await;
    g.run
        .console
        .remove_services(&g.run.id, APPROVER, &["up".into()])
        .expect("remove up");
    g.add("up");
    g.reply(held, 403).await;
    g.exchange(LIST, 404).await;
    g.quiet().await;
    assert_eq!(g.run.hits.load(Ordering::SeqCst), 0);
    g.check_audit();
}

#[tokio::test]
async fn a_second_service_can_require_quorum_and_revoke_the_whole_connection() {
    let second = "b@example.com";
    let mut g = Gateway::http(Duration::from_secs(5), |trust| {
        trust["vaults"][0]["approvers"] = json!([APPROVER, second]);
        trust["vaults"][0]["services"][1]["two_person"] = json!(true);
    })
    .await;
    g.add("other");
    let init = g.send(INIT);
    let prompt = waiting_approval(&g.run.console).await;
    assert_eq!(prompt.service, "up, other");
    assert_eq!(prompt.quorum_votes, Some(0));
    let push = g.run.push.take().pop().expect("protected push");
    assert!(!push.body.contains("other"));
    g.clean(&push.body);
    g.run
        .console
        .decide_approval(&prompt.id, APPROVER, true)
        .expect("first vote");
    assert!(!init.is_finished());
    assert!(
        g.run
            .console
            .decide_approval(&prompt.id, APPROVER, true)
            .is_err()
    );
    g.run
        .console
        .decide_approval(&prompt.id, second, true)
        .expect("second vote");
    g.sid = g
        .reply(init, 200)
        .await
        .lines()
        .find_map(|line| line.strip_prefix("mcp-session-id: "))
        .expect("ID")
        .to_owned();
    g.exchange(READY, 202).await;
    let held = g.send(&invoke("call", target("POST")));
    let request = waiting_approval(&g.run.console).await;
    assert_eq!(request.service, "up");
    g.run
        .console
        .remove_services(&g.run.id, APPROVER, &["other".into()])
        .expect("remove second service");
    g.reply(held, 403).await;
    g.exchange(LIST, 404).await;
    g.quiet().await;
    g.check_audit();
}

#[tokio::test]
async fn reload_and_pause_revoke_builtin_requests() {
    use crate::admin_api::SwitchAction::On;
    let mut g = Gateway::http(Duration::from_secs(5), |_| {}).await;
    g.connect().await;
    let held = g.send(&invoke("call", target("POST")));
    waiting_approval(&g.run.console).await;
    g.run.console.reload(APPROVER).expect("reload");
    g.reply(held, 403).await;
    g.exchange(examples()[1], 404).await;
    g.sid.clear();
    let init = g.send(INIT);
    waiting_approval(&g.run.console).await;
    g.run
        .console
        .kill_switch(On, None, APPROVER)
        .await
        .expect("pause");
    assert!(!g.reply(init, 403).await.contains("mcp-session-id"));
    g.quiet().await;
    g.check_audit();
}

#[tokio::test]
async fn scoped_connection_rules_and_shared_last_slot_do_not_spend_http_quota() {
    let block = json!([{"name":"offline","path":"/initialize","action":"block"}]);
    for scope in [RuleScope::Global, RuleScope::Vault, RuleScope::Service] {
        let g = Gateway::http(Duration::from_secs(3), |trust| match scope {
            RuleScope::Global => trust["rules"] = block.clone(),
            RuleScope::Vault => trust["vaults"][0]["rules"] = block.clone(),
            RuleScope::Service => trust["vaults"][0]["services"][0]["rules"] = block.clone(),
        })
        .await;
        g.exchange(INIT, 403).await;
        assert!(g.run.push.take().is_empty());
    }
    let mut g = Gateway::http(Duration::from_secs(5), |trust| {
        trust["rules"] = one_slot();
        trust["vaults"][0]["rules"] = one_slot();
        trust["vaults"][0]["services"][1]["rules"] = one_slot();
    })
    .await;
    g.add("other");
    let a = g.send(INIT);
    let b = g.send(INIT);
    let prompts = timeout(Duration::from_secs(2), async {
        loop {
            let pending = g.run.console.approvals();
            if pending.len() == 2 {
                break pending;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both prompts");
    for p in prompts {
        assert_eq!(p.service, "up, other");
        g.run
            .console
            .decide_approval(&p.id, APPROVER, true)
            .expect("decision");
    }
    let mut responses = [a.await.expect("a"), b.await.expect("b")];
    responses.sort();
    assert!(responses[0].starts_with("HTTP/1.1 200 "));
    assert!(responses[1].starts_with("HTTP/1.1 429 "));
    assert_retry_after(&responses[1]);
    g.sid = responses[0]
        .lines()
        .find_map(|s| s.strip_prefix("mcp-session-id: "))
        .expect("ID")
        .to_owned();
    g.exchange(READY, 202).await;
    let e = examples();
    assert_eq!(
        result(&g.exchange(e[1], 200).await)["services"]
            .as_array()
            .expect("service list")
            .len(),
        2
    );
    for _ in 0..2 {
        assert_eq!(result(&g.exchange(e[2], 200).await)["outcome"], "allow");
    }
    let task = g.send(e[3]);
    g.answer("GET", 200, "text/plain", "ok").await;
    g.reply(task, 200).await;
    assert_eq!(
        result(&g.exchange(e[2], 200).await)["outcome"],
        "rate_limited"
    );
    g.exchange(e[3], 429).await;
    g.quiet().await;
}

#[tokio::test]
async fn body_predicates_and_timeout_never_release_the_rpc_envelope() {
    let mut g = Gateway::http(Duration::from_secs(1), |trust| {
        trust["vaults"][0]["services"][0]["rules"] = json!([{"name":"freeze","path":"/items","methods":["POST"],"action":"block","json_equals":{"pointer":"/action","value":"delete"}}]);
        trust["vaults"][0]["services"][1]["rules"] = json!([{"name":"hold","path":"/initialize","action":"approval","json_equals":{"pointer":"/action","value":"test"}}]);
    }).await;
    g.add("other");
    g.connect().await;
    assert!(!g.exchange(examples()[1], 200).await.contains("other"));
    let mut args = target("POST");
    assert_eq!(
        result(&g.exchange(&invoke("check", args.clone()), 200).await)["reason"],
        "body_unavailable"
    );
    for body in [Value::Null, json!({"action":"delete"})] {
        args["body"] = body;
        g.exchange(&invoke("call", args.clone()), 403).await;
    }
    assert!(g.run.push.take().is_empty());
    args["body"] = json!({"action":"test","password":ARG});
    let payload = invoke("call", args);
    assert!(g.exchange(&payload, 403).await.contains("approval_timeout"));
    let task = g.send(&payload);
    waiting_approval(&g.run.console).await;
    g.run
        .console
        .stop_session(&g.run.id, APPROVER)
        .expect("stop");
    g.reply(task, 403).await;
    for push in g.run.push.take() {
        g.clean(&push.body);
    }
    g.exchange(LIST, 401).await;
    g.quiet().await;
    g.check_audit();
}

#[tokio::test]
async fn malformed_arguments_and_unsafe_results_are_not_relayed_or_logged() {
    let mut g = Gateway::http(Duration::from_secs(5), |_| {}).await;
    g.connect().await;
    for path in [
        "http://example.com/items",
        "//items",
        "/%2e./items",
        "/items?secret=value",
        "/r/up/items",
        "/mcp",
        "/.boopie/v1/session",
        "/items#top",
        "/a%2fb",
    ] {
        g.exchange(
            &invoke("call", json!({"service":"up","method":"GET","path":path})),
            400,
        )
        .await;
    }
    for (tool, key, value) in [
        ("check", "path", json!("/user@example.com")),
        ("call", "path", json!("/user@example.com")),
        ("call", "headers", json!({"host":"ignored"})),
        ("check", "body", json!({})),
        ("call", "method", json!("CONNECT")),
        ("call", "body", json!(&g.sid)),
        ("call", "body", json!(&g.run.token)),
        (
            "call",
            "path",
            json!(format!("/%{:02x}{}", g.sid.as_bytes()[0], &g.sid[1..])),
        ),
        ("services", "name", json!("up")),
    ] {
        let mut args = target("GET");
        args[key] = value;
        g.exchange(&invoke(tool, args), 400).await;
    }
    g.quiet().await;
    let e = examples();
    for (status, ty, data) in [
        (200, "text/plain", KEY),
        (200, "text/plain", g.run.token.as_str()),
        (200, "text/plain", g.sid.as_str()),
        (200, "application/json", r#"{"key":"file\u002dtoken"}"#),
        (200, "application/json", r#"["file-","token"]"#),
        (200, "application/json", r#"{"x":1,"x":2}"#),
        (200, "application/octet-stream", "unchecked"),
        (200, "text/plain; charset=utf-16", KEY),
        (206, "text/plain", "partial"),
        (302, "text/plain", KEY),
        (500, "text/plain", KEY),
        (200, "text/plain", &"x".repeat(256 * 1024 + 1)),
    ] {
        let task = g.send(e[3]);
        g.answer("GET", status, ty, data).await;
        g.reply(task, 502).await;
    }
    write_secret(&g.run.creds, "up.token", "short");
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("log listener");
    let request = builtin(&g.run.token, &g.sid, e[3]);
    let (response, handled) = tokio::join!(
        raw(listener.local_addr().expect("proxy address"), &request),
        async {
            handle(
                &g.run.console,
                listener.accept().await.expect("proxy accept").0,
            )
            .await
        }
    );
    for text in [
        response.clone(),
        handled.err().map(|e| log_line(&e)).unwrap_or_default(),
    ] {
        g.clean(&text);
        assert!(!text.contains("short"));
    }
    assert!(response.starts_with("HTTP/1.1 502 "));
    g.quiet().await;
    g.check_audit();
}

#[tokio::test]
async fn revocation_during_credential_lookup_fences_the_final_send() {
    let p = placements().await;
    let init = builtin(&p.token, "", INIT);
    let addr = p.proxy;
    let task = tokio::spawn(async move { raw(addr, &init).await });
    let prompt = waiting_approval(&p.console).await;
    p.console
        .decide_approval(&prompt.id, APPROVER, true)
        .expect("approve connection");
    let response = task.await.expect("initialize");
    let sid = response
        .lines()
        .find_map(|s| s.strip_prefix("mcp-session-id: "))
        .expect("ID");
    let args = json!({"service":"hdr","method":"GET","path":"/items"});
    for payload in [
        READY.to_string(),
        invoke("services", json!({})),
        invoke("check", args.clone()),
    ] {
        let reply = raw(addr, &builtin(&p.token, sid, &payload)).await;
        assert!(reply.starts_with("HTTP/1.1 20") && !reply.contains(HEADER_VALUE));
    }
    assert!(p.store.calls.lock().expect("calls").is_empty());
    let (started, wait) = tokio::sync::oneshot::channel();
    let (release, resume) = tokio::sync::oneshot::channel();
    *p.store.pause.lock().expect("pause") = Some(FetchPause { started, resume });
    let req = builtin(&p.token, sid, &invoke("call", args));
    let task = tokio::spawn(async move { raw(addr, &req).await });
    timeout(Duration::from_secs(2), wait)
        .await
        .expect("lookup started")
        .expect("signal");
    p.console
        .stop_session(&prompt.session_id, APPROVER)
        .expect("stop");
    release.send(()).expect("resume");
    let reply = task.await.expect("call");
    assert!(reply.starts_with("HTTP/1.1 403 "));
    assert_eq!(p.store.calls.lock().expect("calls").len(), 1);
    assert_eq!(p.hits.load(Ordering::SeqCst), 0);
    let audit = std::fs::read_to_string(p.state.join(crate::audit::AUDIT_FILE)).expect("audit");
    for output in [&reply, &audit, &p.push.take().pop().expect("prompt").body] {
        for secret in [HEADER_VALUE, "HDR_KEY", &p.token, sid] {
            assert!(!output.contains(secret));
        }
    }
}
