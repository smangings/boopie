use super::*;
use crate::console::{MAX_PENDING_PER_SESSION, lock};
use crate::permission::Permission;
use serde_json::json;

const GOOD: &str = r#"{"service":"up","minutes":1,"reason":"Review inventory"}"#;

fn audit_text(run: &Running) -> String {
    std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit")
}

async fn lab(wait: Duration) -> Running {
    let run = running(wait).await;
    run.console
        .grant(&run.id, "approver", "up", None, Permission::Approval)
        .expect("grant");
    run
}

#[tokio::test]
async fn request_rejects_invalid_json_bad_auth_and_token_bearing_text_without_echoes() {
    let run = lab(Duration::from_secs(1)).await;
    let other = crate::util::random_hex(32);
    let known = synthetic_github_token();
    let mut output = String::new();
    for token in [None, Some(other.as_str())] {
        let reply = route(&run, "POST", REQUEST_ROUTE, token, GOOD).await;
        assert_eq!(decision(&reply).as_deref(), Some("unauthenticated"));
        output.push_str(&reply);
    }
    for body in [
        r#"["up",null,1,"Review inventory"]"#.into(),
        GOOD.replace("1,", "0,"),
        GOOD.replace("1,", "121,"),
        GOOD.replace("1,", "1.5,"),
        GOOD.replace("Review inventory", "  "),
        GOOD.replace("Review inventory", "line\\nbreak"),
        GOOD.replace("Review inventory", &"x".repeat(241)),
        GOOD.replace("Review inventory", &format!("prefix{}", run.token)),
        GOOD.replace("Review inventory", &known),
        GOOD.replace("Review inventory", &"%30".repeat(64)),
        GOOD.replace("Review inventory", &other),
        GOOD.replace("up", &run.token),
        GOOD.replace("1,", "1,\"minutes\":2,"),
        GOOD.replace("1,", "1,\"session\":\"other\","),
        json!({"service":"up","minutes":1,"reason":"x".repeat(MAX_REQUEST_BODY)}).to_string(),
    ] {
        let reply = route(&run, "POST", REQUEST_ROUTE, Some(&run.token), &body).await;
        assert_eq!(decision(&reply).as_deref(), Some("bad_request"));
        output.push_str(&reply);
    }
    assert!(run.push.take().is_empty());
    assert!(lock(&run.console.inner).pending.is_empty());
    assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    output.push_str(&audit_text(&run));
    for sentinel in [&run.token, &other, &known, "file-token", "inventory"] {
        assert!(!output.contains(sentinel));
    }
}

#[tokio::test]
async fn requested_service_window_only_releases_later_eligible_calls() {
    let run = lab(Duration::from_secs(3)).await;
    let approve = async {
        let push = loop {
            if let Some(push) = run.push.take().pop() {
                break push;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        let id = push
            .click
            .as_ref()
            .expect("link")
            .rsplit('/')
            .next()
            .expect("id");
        run.console
            .approve_requested(id, "approver")
            .expect("approve");
    };
    let (reply, _) = tokio::join!(
        route(&run, "POST", REQUEST_ROUTE, Some(&run.token), GOOD),
        async {
            tokio::time::timeout(Duration::from_secs(3), approve)
                .await
                .expect("prompt");
        }
    );
    assert!(reply.starts_with("HTTP/1.1 200"));
    assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    let allowed = call(&run, "GET", "/items", "").await;
    assert!(allowed.starts_with("HTTP/1.1 200"));
    assert!(last_seen(&run.seen).contains("file-token"));
    let blocked = call(&run, "GET", "/admin/keys", "").await;
    assert_eq!(decision(&blocked).as_deref(), Some("denied"));
    assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    let outputs = format!("{reply}{allowed}{blocked}{}", audit_text(&run));
    for secret in [run.token.as_str(), "file-token", "inventory"] {
        assert!(!outputs.contains(secret));
    }
}

#[tokio::test]
async fn timeout_and_disconnect_retire_requests_and_keep_abandoned_queue_charges() {
    let run = lab(Duration::from_millis(50)).await;
    let listener = TcpListener::bind((run.proxy.ip(), 0))
        .await
        .expect("listen");
    let request = format!(
        "POST {REQUEST_ROUTE} HTTP/1.1\r\nProxy-Authorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{GOOD}",
        run.token,
        GOOD.len()
    );
    let (reply, handled) =
        tokio::join!(raw(listener.local_addr().expect("addr"), &request), async {
            let (stream, _) = listener.accept().await.expect("accept");
            handle(&run.console, stream).await
        });
    let log = handled.err().map(|e| log_line(&e)).unwrap_or_default();
    assert_eq!(decision(&reply).as_deref(), Some("approval_timeout"));
    let outputs = format!("{reply}{log}{:?}{}", run.push.take(), audit_text(&run));
    for secret in [run.token.as_str(), "file-token", "inventory"] {
        assert!(!outputs.contains(secret));
    }
    assert!(audit_text(&run).contains("approval_timeout"));
    assert!(run.console.windows().is_empty());
    let run = lab(Duration::from_secs(30)).await;
    let wire = format!(
        "POST {REQUEST_ROUTE} HTTP/1.1\r\nProxy-Authorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{GOOD}",
        run.token,
        GOOD.len()
    );
    for count in 1..=MAX_PENDING_PER_SESSION {
        let mut stream = TcpStream::connect(run.proxy).await.expect("connect");
        stream.write_all(wire.as_bytes()).await.expect("write");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&run.console.inner).abandoned.len() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled");
        let push = run.push.take().pop().expect("prompt");
        let id = push
            .click
            .as_ref()
            .expect("link")
            .rsplit('/')
            .next()
            .expect("id");
        assert!(run.console.approve_requested(id, "approver").is_err());
        assert!(audit_text(&run).contains(id));
        assert!(!format!("{push:?}").contains("inventory"));
    }
    let reply = route(&run, "POST", REQUEST_ROUTE, Some(&run.token), GOOD).await;
    assert_eq!(decision(&reply).as_deref(), Some("busy"));
    assert_eq!(
        decision(&call(&run, "GET", "/", "").await).as_deref(),
        Some("busy")
    );
    assert!(run.console.windows().is_empty());
    assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    assert!(!audit_text(&run).contains("inventory"));
}
