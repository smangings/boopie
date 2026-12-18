use super::*;
use crate::console::{Console, OpenOpts, TrustConfig};
use crate::testutil::{seal_file, temp_dir, write_private};
use crate::util::random_hex;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tower::ServiceExt;

const LOCAL: &str = "127.0.0.1:0";

async fn send(addr: SocketAddr, head: &str) -> String {
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.write_all(head.as_bytes()).await.expect("write");
    let mut out = String::new();
    sock.read_to_string(&mut out).await.expect("read");
    assert!(out.contains("Connection: close\r\n"));
    assert!(out.contains("Cache-Control: no-store\r\n"));
    assert!(out.contains("X-Content-Type-Options: nosniff\r\n"));
    out
}

#[tokio::test]
async fn startup_requires_a_specific_bind_and_private_token() {
    let dir = temp_dir("metrics");
    assert!(
        Endpoint::from_env("BOOPIE_TEST_UNSET_METRICS_BIND", &dir)
            .await
            .expect("off")
            .address()
            .is_none()
    );
    assert!(Endpoint::bind(LOCAL, &dir).await.is_err());
    let path = dir.join("metrics_token");
    for value in [
        random_hex(15),
        " ".repeat(64),
        format!("{}\ninvalid", random_hex(32)),
    ] {
        write_private(&path, value.as_bytes());
        let error = Endpoint::bind(LOCAL, &dir)
            .await
            .err()
            .expect("invalid token");
        assert!(error.contains("metrics_token") && !error.contains(&value));
    }
    let token = random_hex(32);
    write_private(&path, token.as_bytes());
    for addr in ["", "invalid", "[::]:0", "0.0.0.0:0", "[::ffff:0.0.0.0]:0"] {
        assert!(Endpoint::bind(addr, &dir).await.is_err());
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    let error = Endpoint::bind(LOCAL, &dir)
        .await
        .err()
        .expect("public token");
    assert!(!error.contains(&token));
    std::fs::remove_file(path).expect("remove");
    seal_file(
        &dir,
        &crate::sealed::SealKey::generate(),
        "metrics_token",
        token.as_bytes(),
    );
    assert!(Endpoint::bind(LOCAL, &dir).await.is_ok());
}

#[tokio::test]
async fn only_the_dedicated_socket_and_a_single_bearer_can_scrape() {
    let creds = temp_dir("metrics-creds");
    let state = temp_dir("metrics-state");
    let token = random_hex(32);
    let bad = random_hex(32);
    write_private(&creds.join("metrics_token"), token.as_bytes());
    let endpoint = Endpoint::bind(LOCAL, &creds).await.expect("bind");
    let addr = endpoint.address().expect("address");
    let mut opts = OpenOpts::new("https://example.com", "proxy");
    opts.metrics_bind = Some(addr);
    let reuse = TrustConfig::parse(
        br#"{"vaults":[{"name":"lab","services":[{
        "name":"test","scheme":"http","host":"127.0.0.1:1","permission":"always",
        "credential":{"header":"authorization","value_file":"metrics_token"}
    }]}]}"#,
    )
    .expect("config");
    let mut unsafe_opts = OpenOpts::new("https://example.com", "proxy");
    unsafe_opts.metrics_bind = Some(addr);
    let err = Console::open(reuse, &state, &creds, unsafe_opts)
        .err()
        .expect("refuse token reuse");
    assert!(err.contains("metrics_token") && !err.contains(&token));
    let console = Console::open(
        TrustConfig::parse(br#"{"vaults":[]}"#).expect("config"),
        &state,
        &creds,
        opts,
    )
    .expect("console");
    let source = console.clone();
    let task = tokio::spawn(endpoint.serve(move |n| source.render_metrics(n)));
    let request = |headers: &str| format!("GET /metrics HTTP/1.1\r\n{headers}\r\n");
    let auth = format!("Authorization: Bearer {token}\r\n");
    let unauthorized = send(addr, &request("")).await;
    assert!(unauthorized.starts_with("HTTP/1.1 401 "));
    assert!(unauthorized.contains("WWW-Authenticate: Bearer\r\n"));
    for header in [
        format!("Authorization: Bearer {bad}\r\n"),
        format!("Authorization: Bearer {}\r\n", &token[..32]),
        format!("Authorization: Basic {token}\r\n"),
        format!("{auth}{auth}"),
        format!("Proxy-Authorization: Bearer {token}\r\n"),
    ] {
        assert_eq!(send(addr, &request(&header)).await, unauthorized);
    }
    let ok = send(addr, &request(&auth)).await;
    assert!(ok.starts_with("HTTP/1.1 200 "));
    assert!(ok.contains("text/plain; version=0.0.4"));
    assert!(ok.ends_with(&console.render_metrics(6)));
    let admin = http::Request::builder()
        .uri("/metrics")
        .header(crate::gate::APPROVER_HEADER, "approver@example.com")
        .body(boopie_console_server::server::body::RequestBody::new(
            http_body_util::Empty::<bytes::Bytes>::new(),
        ))
        .expect("request");
    let response = crate::console::router(console)
        .oneshot(admin)
        .await
        .expect("router");
    assert_eq!(response.status(), 404);
    let log = std::fs::read_to_string(state.join(crate::audit::AUDIT_FILE)).expect("audit");
    assert!(log.contains(&addr.to_string()));
    // The chain's first record, then the start entry.
    assert_eq!(log.lines().count(), 2);
    assert!(log.lines().next().is_some_and(|l| l.contains("\"chain_start\"")));
    for text in [ok, unauthorized, log] {
        for value in [&token, &bad, &hex::encode(Sha256::digest(token.as_bytes()))] {
            assert!(!text.contains(value));
        }
    }
    task.abort();
}

#[tokio::test]
async fn rejects_bodies_extra_routes_and_oversize_heads_and_caches_scrapes() {
    let dir = temp_dir("metrics");
    let token = random_hex(32);
    write_private(&dir.join("metrics_token"), token.as_bytes());
    let endpoint = Endpoint::bind(LOCAL, &dir).await.expect("bind");
    let addr = endpoint.address().expect("addr");
    let renders = Arc::new(Counter::default());
    let count = renders.clone();
    let task = tokio::spawn(endpoint.serve(move |_| {
        count.inc();
        String::from("sample 1\n")
    }));
    let head = format!("GET /metrics HTTP/1.1\r\nAuthorization: Bearer {token}\r\n");
    for (request, code) in [
        (
            "POST /metrics HTTP/1.1\r\nContent-Length: 128\r\n\r\n".into(),
            405,
        ),
        ("HEAD /metrics HTTP/1.1\r\n\r\n".into(), 405),
        (format!("GET /metrics?{token} HTTP/1.1\r\n\r\n"), 404),
        ("GET / HTTP/1.1\r\n\r\n".into(), 404),
        (format!("{head}Content-Length: 1\r\n\r\n"), 400),
        (format!("{head}Transfer-Encoding: chunked\r\n\r\n"), 400),
        (
            format!("{head}X: {}", "a".repeat(8192 - head.len() - 3)),
            400,
        ),
    ] {
        let response = send(addr, &request).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {code} ")),
            "{response}"
        );
        assert!(!response.contains(&token));
    }
    assert_eq!(renders.get(), 0);
    for _ in 0..5 {
        assert!(
            send(addr, &format!("{head}\r\n"))
                .await
                .ends_with("sample 1\n")
        );
    }
    assert_eq!(renders.get(), 1);
    task.abort();
}

#[tokio::test]
async fn slow_headers_cannot_use_more_than_four_slots() {
    let dir = temp_dir("metrics");
    write_private(&dir.join("metrics_token"), random_hex(32).as_bytes());
    let endpoint = Endpoint::bind(LOCAL, &dir).await.expect("bind");
    let addr = endpoint.address().expect("addr");
    let task = tokio::spawn(endpoint.serve(|_| unreachable!()));
    let mut slow = Vec::new();
    for _ in 0..4 {
        slow.push(TcpStream::connect(addr).await.expect("connect"));
    }
    assert!(send(addr, "").await.starts_with("HTTP/1.1 503 "));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    for mut sock in slow {
        let mut response = String::new();
        sock.read_to_string(&mut response).await.expect("closed");
        assert!(response.starts_with("HTTP/1.1 408 "));
    }
    task.abort();
}

#[test]
fn histogram_is_cumulative_and_includes_exact_boundaries() {
    let h = Histogram::new(&[10, 1000]);
    for ms in [1, 10, 11, 1100] {
        h.observe(Duration::from_millis(ms));
    }
    let mut text = Text::new("test", 1, 0);
    text.histogram("wait_seconds", "", &h);
    assert!(text.finish().ends_with("wait_seconds_bucket{le=\"0.01\"} 2\nwait_seconds_bucket{le=\"1\"} 3\nwait_seconds_bucket{le=\"+Inf\"} 4\nwait_seconds_sum 1.122\nwait_seconds_count 4\n"));
}

pub(crate) fn series(text: &str, allowed_services: &[&str]) -> Vec<String> {
    let mut keys = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let (key, value) = line.split_once(' ').expect("sample");
        assert!(value.parse::<f64>().is_ok());
        if let Some((_, labels)) = key.split_once('{') {
            for pair in labels.strip_suffix('}').expect("labels").split(',') {
                let (name, value) = pair.split_once('=').expect("label");
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .expect("quoted");
                assert!(
                    match name {
                        "vault" => matches!(value, "lab" | "_other"),
                        "service" => value == "_other" || allowed_services.contains(&value),
                        "outcome" =>
                            crate::agent_api::Decision::parse(value).is_some()
                                || matches!(
                                    value,
                                    "approved"
                                        | "forwarded"
                                        | "requested"
                                        | "timed_out"
                                        | "auto_released"
                                        | "expired"
                                        | "refused"
                                        | "sent"
                                        | "deny_sent"
                                        | "released"
                                        | "held"
                                ),
                        "class" => matches!(value, "2xx" | "3xx" | "4xx" | "5xx" | "other"),
                        "source" => matches!(value, "file" | "secret_store" | "oauth" | "mint"),
                        "reason" => matches!(
                            value,
                            "search"
                                | "unknown_item"
                                | "no_reason"
                                | "replay"
                                | "deny_listed"
                                | "renamed"
                                | "busy"
                                | "identity_credential"
                                | "other"
                        ),
                        "state" => matches!(value, "open" | "expired" | "ended" | "up" | "down"),
                        "version" => value == env!("CARGO_PKG_VERSION"),
                        "le" => value == "+Inf" || value.parse::<f64>().is_ok(),
                        _ => false,
                    },
                    "unexpected label: {pair}"
                );
            }
        }
        keys.push(key.to_owned());
    }
    keys.sort();
    assert!(keys.windows(2).all(|pair| pair[0] != pair[1]));
    keys
}
