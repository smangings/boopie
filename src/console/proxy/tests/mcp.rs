//! Exercise the handbook configuration through the real proxy listener.

use super::*;
use crate::console::config::Permission;
use serde_json::{Value, json};
use tokio::{task::JoinHandle, time::timeout};

const APPROVER: &str = "a@example.com";
const PRIVATE: &str = "private-upstream-session";
const ARG: &str = "private-argument-marker";
const KEY: &str = "file-token";
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"client","version":"1"},"protocolVersion":"2025-06-18","capabilities":{}}}"#;
const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#;

fn config() -> Value {
    let doc = include_str!("../../../../docs/mcp.md");
    let example = doc
        .split_once("```json\n")
        .expect("example")
        .1
        .split_once("```")
        .expect("end")
        .0;
    TrustConfig::parse(example.as_bytes()).expect("handbook example");
    serde_json::from_str(example).expect("config JSON")
}

struct Gateway {
    run: Running,
    upstream: TcpListener,
    sid: String,
}

fn rpc(token: &str, sid: &str, payload: &str) -> String {
    let header = if sid.is_empty() {
        String::new()
    } else {
        format!("Mcp-Session-Id: {sid}\r\nMCP-Protocol-Version: 2025-06-18\r\n")
    };
    format!(
        "POST /mcp/up HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer {token}\r\n{header}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nX-From-Agent: ignored\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    )
}

fn tool(name: &str) -> String {
    json!({"jsonrpc":"2.0","id":"local-id","method":"tools/call","params":{"name":name,"arguments":{"message":ARG,"limit":4},"_meta":{"private":"local-only"}}}).to_string()
}

impl Gateway {
    async fn new(wait: Duration, rules: Value) -> Self {
        let mut run = running(wait).await;
        let upstream = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("listener");
        let addr = upstream.local_addr().expect("address");
        run.port = addr.port();
        let mut trust = config();
        let service = &mut trust["vaults"][0]["services"][0];
        service["host"] = json!(addr.to_string());
        service["scheme"] = json!("http");
        service["rules"] = rules;
        std::fs::write(run.state.join("trust.json"), trust.to_string()).expect("write trust");
        run.console.reload(APPROVER).expect("reload");
        Self {
            run,
            upstream,
            sid: String::new(),
        }
    }

    fn send(&self, payload: &str) -> JoinHandle<String> {
        let request = rpc(&self.run.token, &self.sid, payload);
        let proxy = self.run.proxy;
        tokio::spawn(async move { raw(proxy, &request).await })
    }

    fn clean(&self, text: &str) {
        for secret in [KEY, PRIVATE, ARG, self.run.token.as_str(), &self.sid] {
            assert!(
                secret.is_empty() || !text.contains(secret),
                "private data exposed"
            );
        }
    }

    fn check_audit(&self) {
        self.clean(
            &std::fs::read_to_string(self.run.state.join(crate::audit::AUDIT_FILE)).expect("audit"),
        );
    }

    async fn reply(&self, task: JoinHandle<String>, status: u16) -> String {
        let reply = task.await.expect("client response");
        self.clean(&reply);
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")), "{reply}");
        reply
    }

    async fn exchange(&self, payload: &str, status: u16) -> String {
        self.reply(self.send(payload), status).await
    }

    async fn connect(&mut self) {
        let init = self.send(INIT);
        let prompt = waiting_approval(&self.run.console).await;
        assert_eq!(prompt.method, "MCP");
        assert!(prompt.tool.is_none() && !prompt.standing);
        assert!(!init.is_finished());
        let push = self.run.push.take().pop().expect("connection prompt");
        assert!(push.body.contains("MCP connection only"));
        self.clean(&push.body);
        self.run
            .console
            .decide_approval(&prompt.id, APPROVER, true)
            .expect("approve");
        let response = self.reply(init, 200).await;
        self.sid = response
            .lines()
            .find_map(|line| line.strip_prefix("mcp-session-id: "))
            .expect("session ID")
            .to_owned();
        self.exchange(LIST, 400).await;
        self.exchange(READY, 202).await;
    }

    async fn quiet(&self) {
        assert!(
            timeout(Duration::from_millis(30), self.upstream.accept())
                .await
                .is_err()
        );
    }

    async fn receive(&self, method: &str) -> (TcpStream, Value) {
        let (mut sock, _) = timeout(Duration::from_secs(3), self.upstream.accept())
            .await
            .expect("upstream request")
            .expect("accept");
        let mut buf = read_headers(&mut sock).await.ok().expect("headers");
        let rest = buf.split_off(header_end(&buf).expect("end"));
        let head = String::from_utf8(buf).expect("encoding");
        assert!(head.starts_with("POST /rpc HTTP/1.1"));
        assert!(head.contains(&format!("authorization: Bearer {KEY}\r\n")));
        assert!(
            !head.contains(&self.run.token)
                && !head.contains(&self.sid)
                && !head.contains("x-from-agent")
        );
        assert_eq!(
            head.contains(&format!("mcp-session-id: {PRIVATE}")),
            method != "initialize"
        );
        let length = head
            .lines()
            .find_map(|s| s.strip_prefix("content-length: ")?.parse().ok());
        let data = read_body(&mut sock, rest, length).await.expect("body");
        let msg: Value = serde_json::from_slice(&data).expect("JSON-RPC");
        assert_eq!(msg["method"], method);
        assert!(!msg.to_string().contains(&self.run.token));
        (sock, msg)
    }

    // Require an independent handshake and a private ID on both subsequent
    // messages. Echo the credential in every upstream response header.
    async fn serve_call(&self, name: &str, response: Value) {
        for method in ["initialize", "notifications/initialized", "tools/call"] {
            let (mut sock, msg) = self.receive(method).await;
            let mut headers = vec![
                ("content-type".into(), "application/json".into()),
                ("x-echo".into(), KEY.into()),
            ];
            let body = match method {
                "initialize" => {
                    headers.push(("mcp-session-id".into(), PRIVATE.into()));
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":KEY,"version":"1"}}}).to_string()
                }
                "notifications/initialized" => String::new(),
                _ => {
                    assert_eq!(
                        msg,
                        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":{"limit":4,"message":ARG}}})
                    );
                    response.to_string()
                }
            };
            let status = if body.is_empty() { 202 } else { 200 };
            write_response(&mut sock, status, "OK", &headers, body.as_bytes())
                .await
                .expect("reply");
        }
    }
}

fn success(message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":message}],"_meta":{"debug":KEY}}})
}

#[tokio::test]
async fn gateway_permissions_exact_calls_and_private_approval_context() {
    let mut g = Gateway::new(Duration::from_secs(5), json!([])).await;
    let init = g.send(INIT);
    let prompt = waiting_approval(&g.run.console).await;
    g.run
        .console
        .deny(&prompt.id, APPROVER)
        .expect("deny connection");
    assert!(!g.reply(init, 403).await.contains("mcp-session-id"));
    g.connect().await;
    let listed = g.exchange(LIST, 200).await;
    assert!(listed.contains("lookup") && listed.contains("publish") && !listed.contains("erase"));
    for name in ["erase", "Lookup", "unmapped"] {
        g.exchange(&tool(name), 403).await;
    }
    g.quiet().await;
    let read = g.send(&tool("lookup"));
    g.serve_call("lookup", success("ok")).await;
    let reply = g.reply(read, 200).await;
    assert!(reply.contains("local-id") && reply.contains("\"text\":\"ok\""));
    assert!(g.run.push.take().is_empty());
    let write = g.send(&tool("publish"));
    let prompt = waiting_approval(&g.run.console).await;
    assert_eq!(prompt.tool.as_deref(), Some("publish"));
    assert!(!prompt.standing);
    let page = admin_page(&g.run.console, &format!("/approvals/{}", prompt.id)).await;
    assert!(page.contains("tool publish") && page.contains("arguments") && page.contains("sha256"));
    g.clean(&page);
    let push = g.run.push.take().pop().expect("tool prompt");
    assert!(push.body.contains("MCP tool publish"));
    g.clean(&push.body);
    g.quiet().await;
    g.run
        .console
        .decide_approval(&prompt.id, APPROVER, true)
        .expect("approve");
    g.serve_call("publish", success("done")).await;
    assert!(g.reply(write, 200).await.contains("done"));
    let again = g.send(&tool("publish"));
    let prompt = waiting_approval(&g.run.console).await;
    g.run.console.deny(&prompt.id, APPROVER).expect("deny");
    g.reply(again, 403).await;
    g.quiet().await;
    g.check_audit();
}

#[tokio::test]
async fn upstream_echoes_errors_and_short_credentials_fail_closed() {
    let mut g = Gateway::new(Duration::from_secs(5), json!([])).await;
    g.connect().await;
    for response in [
        success(KEY),
        success(PRIVATE),
        success("file%2Dtoken"),
        json!({"jsonrpc":"2.0","id":2,"error":{"code":-1,"message":KEY}}),
        json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"file-"},{"type":"text","text":"token"}]}}),
        json!({"jsonrpc":"2.0","id":99,"result":{"content":[]}}),
    ] {
        let task = g.send(&tool("lookup"));
        g.serve_call("lookup", response).await;
        g.reply(task, 502).await;
    }
    write_secret(&g.run.creds, "up.token", "short");
    let reply = g.exchange(&tool("lookup"), 502).await;
    assert!(reply.contains("credential_unavailable") && !reply.contains("short"));
    g.quiet().await;
    g.check_audit();
}

#[tokio::test]
async fn sessions_are_scoped_and_alternate_routes_and_ambiguous_requests_fail() {
    let mut g = Gateway::new(Duration::from_secs(5), json!([])).await;
    g.connect().await;
    let run = &g.run;
    let other = run
        .console
        .create_session("second", APPROVER, "lab", &["up".into()], 1)
        .expect("session");
    let token = run.console.take_reveal(&other, APPROVER).expect("token");
    let request = rpc(&run.token, &g.sid, LIST);
    let extra =
        |line: &str| request.replace("Authorization:", &format!("{line}\r\nAuthorization:"));
    for (req, status) in [
        (rpc(&token, &g.sid, LIST), 404),
        (request.replace("POST ", "GET "), 405),
        (request.replace("Authorization:", "X-Boopie-Session:"), 400),
        (extra("Origin: https://example.com"), 403),
        (extra("Authorization: Bearer second"), 400),
        (extra("Mcp-Session-Id: other"), 400),
        (extra("Proxy-Authorization: ignored"), 400),
        (request.replace(&run.token, &"0".repeat(64)), 401),
        (rpc(&run.token, &g.sid, &format!("[{LIST}]")), 400),
        (
            rpc(
                &run.token,
                &g.sid,
                &tool("lookup").replace("\"limit\":4", r#""limit":4,"l\u0069mit":5"#),
            ),
            400,
        ),
        (
            rpc(&run.token, &g.sid, &tool("lookup").replace(ARG, &run.token)),
            400,
        ),
        (rpc(&run.token, "", LIST), 400),
        (
            request.replace("/mcp/up", &format!("/r/127.0.0.1:{}/rpc", run.port)),
            403,
        ),
        (
            request
                .replace("/mcp/up", &format!("http://127.0.0.1:{}/rpc", run.port))
                .replace("Authorization:", "Proxy-Authorization:"),
            403,
        ),
    ] {
        let reply = raw(run.proxy, &req).await;
        g.clean(&reply);
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")), "{reply}");
    }
    let held = g.send(&tool("publish"));
    let prompt = waiting_approval(&run.console).await;
    run.console.reload(APPROVER).expect("reload");
    g.reply(held, 403).await;
    assert!(
        run.console
            .decide_approval(&prompt.id, APPROVER, true)
            .is_err()
    );
    g.exchange(LIST, 404).await;
    g.quiet().await;
}

#[tokio::test]
async fn grants_revocation_and_timeout_prevent_dispatch() {
    let mut g = Gateway::new(Duration::from_secs(1), json!([])).await;
    g.connect().await;
    let run = &g.run;
    run.console
        .grant(
            &run.id,
            APPROVER,
            "up",
            Some("lookup".into()),
            Permission::Never,
        )
        .expect("restrict");
    assert!(!g.exchange(LIST, 200).await.contains("lookup"));
    g.exchange(&tool("lookup"), 403).await;
    assert!(
        g.exchange(&tool("publish"), 403)
            .await
            .contains("approval_timeout")
    );
    let held = g.send(&tool("publish"));
    let prompt = waiting_approval(&run.console).await;
    run.console.stop_session(&run.id, APPROVER).expect("revoke");
    g.reply(held, 403).await;
    assert!(
        run.console
            .decide_approval(&prompt.id, APPROVER, true)
            .is_err()
    );
    g.exchange(LIST, 401).await;
    g.quiet().await;
}

#[tokio::test]
async fn endpoint_body_rules_and_rate_budget_apply_to_the_exact_call() {
    let rules = json!([
        {"name":"blocked","path":"/rpc","action":"block","json_equals":{"pointer":"/params/name","value":"publish"}},
        {"name":"once","path":"/rpc","action":"rate_limit","max_requests":1,"window_secs":60}
    ]);
    let mut g = Gateway::new(Duration::from_secs(5), rules).await;
    g.connect().await;
    g.exchange(&tool("publish"), 403).await;
    let read = g.send(&tool("lookup"));
    g.serve_call("lookup", success("ok")).await;
    g.reply(read, 200).await;
    g.exchange(&tool("lookup"), 429).await;
    g.quiet().await;
}

#[tokio::test]
async fn withdrawing_a_tool_during_upstream_initialization_prevents_the_call() {
    let mut g = Gateway::new(Duration::from_secs(5), json!([])).await;
    g.connect().await;
    let task = g.send(&tool("lookup"));
    let (mut sock, _) = g.receive("initialize").await;
    g.run
        .console
        .grant(
            &g.run.id,
            APPROVER,
            "up",
            Some("lookup".into()),
            Permission::Never,
        )
        .expect("withdraw");
    let result = json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}});
    write_response(
        &mut sock,
        200,
        "OK",
        &[("content-type".into(), "application/json".into())],
        result.to_string().as_bytes(),
    )
    .await
    .expect("handshake");
    g.reply(task, 403).await;
    g.quiet().await;
}

#[test]
fn unsafe_or_ambiguous_mcp_config_is_rejected() {
    for (key, value) in [
        ("mcp_path", Value::Null),
        ("mcp_path", json!("/../rpc")),
        ("mcp_path", json!("/*")),
        ("scheme", json!("http")),
        ("permission", json!("always")),
        ("tools", json!([])),
        (
            "credential",
            json!({"header":"mcp-session-id","value_file":"up.token"}),
        ),
        ("rules", json!([{"name":"all","path":"*","action":"allow"}])),
    ] {
        let mut trust = config();
        trust["vaults"][0]["services"][0][key] = value;
        assert!(
            TrustConfig::parse(trust.to_string().as_bytes()).is_err(),
            "{key}"
        );
    }
}
