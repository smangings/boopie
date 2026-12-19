//! Streamable HTTP, JSON responses only. Terminate both protocols here:
//! discovery is local, and a connection approval is never a tool permit.

mod upstream;

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use serde_json::{Value, json};

use super::{
    Client, Console, Decision, Duration, ForwardNow, Head, Request, Stop, Via, dispatch,
    json_representation, write_json, write_response, write_stop, write_text,
};
use crate::console::{
    body, body_sha256, config::Permission, lock, policy, preview, sessions::hash_token,
};
use crate::util::{random_hex, unix_now};

pub(super) const PREFIX: &str = "/mcp/";
const VERSION: &str = "2025-06-18";
const SESSION: &str = "mcp-session-id";
const PROTOCOL: &str = "mcp-protocol-version";
const TTL: Duration = Duration::from_secs(3600);
const MAX_JSON: usize = 256 * 1024;

struct Connection {
    session: String,
    service: String,
    expires: Instant,
    initialized: bool,
}

/// Under the console lock; never persisted. Only a digest of the opaque
/// client ID survives the initialize response. Reload and pause clear all.
#[derive(Default)]
pub(in crate::console) struct Sessions(HashMap<String, Connection>);

impl Sessions {
    pub(in crate::console) fn prune(&mut self) {
        let now = Instant::now();
        self.0.retain(|_, c| now < c.expires);
    }

    pub(in crate::console) fn retain_services(&mut self, session: &str, services: &[String]) {
        self.0
            .retain(|_, c| c.session != session || services.contains(&c.service));
    }

    pub(in crate::console) fn active(&self, key: &str, session: &str, service: &str) -> bool {
        self.0.get(key).is_some_and(|c| {
            c.session == session
                && c.service == service
                && c.initialized
                && Instant::now() < c.expires
        })
    }

    fn capacity(&mut self, session: &str) -> Result<(), Stop> {
        self.prune();
        if self.0.len() >= 256 || self.0.values().filter(|c| c.session == session).count() >= 8 {
            return Err(fail(503, Decision::Busy, "too many MCP sessions"));
        }
        Ok(())
    }

    fn open(&mut self, session: &str, service: &str) -> Result<String, Stop> {
        self.capacity(session)?;
        let id = random_hex(32);
        self.0.insert(
            hash_token(&id),
            Connection {
                session: session.into(),
                service: service.into(),
                expires: Instant::now() + TTL,
                initialized: false,
            },
        );
        Ok(id)
    }
}

#[test]
fn connections_are_bounded_and_expire_without_housekeeping() {
    let mut sessions = Sessions::default();
    for _ in 0..8 {
        assert!(sessions.open("session", "service").is_ok());
    }
    assert!(sessions.open("session", "service").is_err());
    let other = sessions.open("other", "service").ok().expect("other ID");
    let key = hash_token(&other);
    let connection = sessions.0.get_mut(&key).expect("digest");
    connection.initialized = true;
    assert!(sessions.active(&key, "other", "service"));
    assert!(!sessions.active(&key, "other", "different"));
    sessions.0.get_mut(&key).expect("connection").expires = Instant::now();
    assert!(!sessions.active(&key, "other", "service"));
    sessions.retain_services("session", &[]);
    sessions.prune();
    assert!(sessions.0.is_empty());
}

#[derive(Clone)]
pub(in crate::console) enum Operation {
    Connect,
    Call { tool: String, connection: String },
}

pub(in crate::console) struct Exchange {
    pub(in crate::console) operation: Operation,
    pub(in crate::console) preview: String,
    id: Value,
}

pub(super) fn check_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
    let mut seen = HashSet::new();
    for (name, value) in headers {
        if !seen.insert(name)
            || matches!(name.as_str(), "proxy-authorization" | "x-boopie-session")
            || (name == "content-length" && !value.bytes().all(|b| b.is_ascii_digit()))
            || (name == PROTOCOL && value != VERSION)
        {
            return Err("ambiguous or unsupported MCP headers");
        }
    }
    Ok(())
}

fn fail(status: u16, decision: Decision, message: &str) -> Stop {
    Stop {
        status,
        decision,
        message: message.into(),
        retry_after: None,
    }
}

fn invalid() -> Stop {
    fail(400, Decision::BadRequest, "invalid MCP request")
}

fn denied() -> Stop {
    fail(403, Decision::Denied, "MCP access denied")
}

fn missing() -> Stop {
    fail(404, Decision::NotFound, "MCP session unavailable")
}

enum Plan {
    Local(Value),
    Accepted,
    Authorize(Box<Request>),
}

fn reply(id: &Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "result":result})
}

pub(super) async fn handle<'a>(
    console: &'a Console,
    mut sock: Client<'a>,
    name: &str,
    head: &Head,
    bytes: &[u8],
) -> Result<(), String> {
    let plan = plan(console, name, head, bytes);
    match plan {
        Err(stop) => write_stop(sock, &stop, Via::Reverse).await,
        Ok(Plan::Local(result)) => write_json(sock, &result).await,
        Ok(Plan::Accepted) => write_response(&mut sock.stream, 202, "Accepted", &[], &[]).await,
        Ok(Plan::Authorize(request)) => dispatch(console, sock, *request).await,
    }
}

fn plan(console: &Console, name: &str, head: &Head, bytes: &[u8]) -> Result<Plan, Stop> {
    // This listener is for native clients only. No browser or CORS origins.
    let header = |field: &str| {
        head.headers
            .iter()
            .find(|(n, _)| n == field)
            .map(|(_, v)| v.as_str())
    };
    if header("origin").is_some() {
        return Err(denied());
    }
    let (config, session, generation) = {
        let inner = lock(&console.inner);
        console.require_running(&inner).map_err(|_| denied())?;
        let session = inner
            .sessions
            .find_token(&head.token)
            .filter(|s| s.is_open(unix_now()))
            .ok_or_else(|| fail(401, Decision::Unauthenticated, "session refused"))?;
        if !session.services.iter().any(|s| s == name) {
            return Err(denied());
        }
        (inner.config.clone(), session.clone(), inner.generation)
    };
    let service = config.service(&session.vault, name).ok_or_else(denied)?;
    let endpoint = service.mcp_path.as_deref().ok_or_else(denied)?;
    if head.method != "POST" {
        return Err(fail(405, Decision::BadRequest, "MCP requires POST"));
    }
    if !json_representation(&head.headers) || bytes.len() > MAX_JSON {
        return Err(invalid());
    }
    let rpc = body::parse_json(bytes).ok_or_else(invalid)?;
    if rpc["jsonrpc"] != "2.0"
        || rpc.as_object().is_none_or(|map| {
            map.keys()
                .any(|k| !matches!(k.as_str(), "method" | "params" | "jsonrpc" | "id"))
        })
    {
        return Err(invalid());
    }
    let method = rpc["method"].as_str().ok_or_else(invalid)?;
    let empty = json!({});
    let params = rpc
        .get("params")
        .unwrap_or(&empty)
        .as_object()
        .ok_or_else(invalid)?;
    let id = &rpc["id"];
    if method == "notifications/initialized" {
        if rpc.get("id").is_some() {
            return Err(invalid());
        }
    } else if !(id.is_i64() || id.as_str().is_some_and(|s| s.len() <= 128)) {
        return Err(invalid());
    }
    let session_id = header(SESSION);
    // Reject even JSON-escaped copies of either client capability in IDs,
    // metadata or arguments. No raw client JSON or headers are forwarded.
    let decoded = rpc.to_string().to_ascii_lowercase();
    if decoded.contains(&head.token)
        || session_id.is_some_and(|s| decoded.contains(&s.to_ascii_lowercase()))
    {
        return Err(invalid());
    }
    let headers = vec![("content-type".into(), "application/json".into())];
    let (operation, preview, body) = if method == "initialize" {
        if session_id.is_some()
            || !params.get("protocolVersion").is_some_and(Value::is_string)
            || !params.get("capabilities").is_some_and(Value::is_object)
            || !params.get("clientInfo").is_some_and(Value::is_object)
        {
            return Err(invalid());
        }
        // Don't ring a phone for an already full connection table. Check
        // again under the lock at publication after the wait.
        lock(&console.inner).mcp.capacity(&session.id)?;
        (
            Operation::Connect,
            "MCP connection only; tool permissions still apply".into(),
            Vec::new(),
        )
    } else {
        let key = hash_token(session_id.ok_or_else(invalid)?);
        {
            let mut inner = lock(&console.inner);
            if inner.generation != generation || !session.is_open(unix_now()) {
                return Err(denied());
            }
            let c = inner
                .mcp
                .0
                .get_mut(&key)
                .filter(|c| {
                    c.session == session.id && c.service == name && Instant::now() < c.expires
                })
                .ok_or_else(missing)?;
            if method == "notifications/initialized" {
                c.initialized = true;
                return Ok(Plan::Accepted);
            }
            if !c.initialized {
                return Err(invalid());
            }
        }
        match method {
            "ping" => return Ok(Plan::Local(reply(id, json!({})))),
            "tools/list" if !params.contains_key("cursor") => {
                let tools: Vec<_> = service
                    .tools
                    .iter()
                    .filter(|t| {
                        policy::listed_permission(&session, service, Some(t)) != Permission::Never
                    })
                    .map(|t| json!({"name":t.name,"inputSchema":{"type":"object"}}))
                    .collect();
                return Ok(Plan::Local(reply(id, json!({"tools":tools}))));
            }
            "tools/call" => {}
            _ => return Err(invalid()),
        }
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let args = params.get("arguments").unwrap_or(&empty);
        if !args.is_object()
            || params
                .keys()
                .any(|k| !matches!(k.as_str(), "name" | "arguments" | "_meta"))
        {
            return Err(invalid());
        }
        if !service.tools.iter().any(|t| t.name == tool) {
            return Err(denied());
        }
        let arguments = args.to_string();
        let masked = preview::Body {
            bytes: arguments.as_bytes(),
            headers: &headers,
        }
        .preview()
        .unwrap_or_default();
        let preview = format!(
            "MCP tool {tool}, arguments {} bytes, sha256 {} {masked}",
            arguments.len(),
            body_sha256(arguments.as_bytes())
        );
        let body = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":args}}).to_string().into_bytes();
        if body.len() > MAX_JSON {
            return Err(invalid());
        }
        (
            Operation::Call {
                tool: tool.to_owned(),
                connection: key,
            },
            preview,
            body,
        )
    };
    let connect = matches!(operation, Operation::Connect);
    Ok(Plan::Authorize(Box::new(Request {
        binding: Some(config.clone()),
        via: Via::Reverse,
        method: if connect { "MCP" } else { "POST" }.into(),
        path: if connect { "/initialize" } else { endpoint }.into(),
        host: service.host.clone(),
        query: String::new(),
        headers,
        body,
        token: head.token.clone(),
        process_bound: false,
        mcp: Some(Exchange {
            operation,
            preview,
            id: id.clone(),
        }),
    })))
}

/// Called only after ordinary policy, including the one-shot approval proof.
pub(super) async fn finish(
    console: &Console,
    mut sock: Client<'_>,
    rpc: Exchange,
    permit: &ForwardNow,
    path: &str,
    body: Vec<u8>,
) -> Result<(), String> {
    if matches!(rpc.operation, Operation::Connect) {
        let result = {
            let mut inner = lock(&console.inner);
            if permit
                .approval
                .as_ref()
                .is_none_or(|a| a.deadline <= Instant::now())
                || inner.generation != permit.generation
                || console.require_running(&inner).is_err()
                || !inner
                    .sessions
                    .get(&permit.session_id)
                    .is_some_and(|s| s.is_open(unix_now()))
            {
                Err(denied())
            } else {
                inner
                    .mcp
                    .open(&permit.session_id, &permit.injection.service)
            }
        };
        let sid = match result {
            Ok(id) => id,
            Err(stop) => return write_stop(sock, &stop, Via::Reverse).await,
        };
        let response = reply(
            &rpc.id,
            json!({"protocolVersion":VERSION,"capabilities":{"tools":{}},
            "serverInfo":{"name":"boopie","version":env!("CARGO_PKG_VERSION")}}),
        );
        let headers = [
            (SESSION.into(), sid),
            ("content-type".into(), "application/json".into()),
            ("cache-control".into(), "no-store".into()),
        ];
        return write_response(
            &mut sock.stream,
            200,
            "OK",
            &headers,
            response.to_string().as_bytes(),
        )
        .await;
    }
    let call = upstream::call(console, sock.series, permit, path, body, &rpc.id);
    match tokio::time::timeout(Duration::from_secs(30), call).await {
        Ok(Ok(response)) => {
            sock.series.forwarded.inc();
            write_json(sock, &response).await
        }
        Ok(Err(stop)) => write_stop(sock, &stop, Via::Reverse).await,
        Err(_) => write_text(sock, 502, "MCP upstream timed out", None, Decision::Timeout).await,
    }
}
