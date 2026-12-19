use super::*;
use crate::console::connections::Scope;
use crate::console::issuance::{Limits, handle};
use crate::session_client::{CREATE, END, POLL, RUN, RunScope, START};
use std::net::{IpAddr, Ipv4Addr};

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[tokio::test]
async fn issuer_recovers_from_an_accept_error_on_the_same_listener() {
    let f = fixture(FULL);
    let cert =
        rcgen::generate_simple_self_signed(vec![Ipv4Addr::LOCALHOST.to_string()]).expect("cert");
    let listener = tokio::net::TcpListener::bind((PEER, 0))
        .await
        .expect("listen");
    let addr = listener.local_addr().expect("address");
    let issuer = Issuer::new(
        listener,
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )
    .expect("issuer");
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_der(cert.cert.der()).expect("root"))
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let mut failed_at = None;
    let server = issuer.serve_with(f.console, async |listener| {
        let Some(start): Option<Instant> = failed_at else {
            failed_at = Some(Instant::now());
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        };
        assert!(
            start.elapsed() >= Duration::from_millis(50),
            "accept spun without backoff"
        );
        listener.accept().await
    });
    tokio::select! {
        _ = server => panic!("issuer exited"),
        reply = client.post(format!("https://{addr}{POLL}")).header("Content-Type", "application/json").body("{}").send() => {
            assert_eq!(reply.expect("TLS response").status(), StatusCode::FORBIDDEN);
        }
    }
}

async fn request(f: &Fix, limits: &Arc<Mutex<Limits>>, peer: IpAddr, path: &str) -> StatusCode {
    let body = match path {
        CREATE => r#"{"key":"invalid","services":["up"],"hours":1}"#,
        POLL => r#"{"id":"unknown","secret":"invalid"}"#,
        _ => "{}",
    };
    issue(f, limits, peer, path, Bytes::from_static(body.as_bytes())).await
}

async fn issue(
    f: &Fix,
    limits: &Arc<Mutex<Limits>>,
    peer: IpAddr,
    path: &str,
    body: Bytes,
) -> StatusCode {
    let req = HttpRequest::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-Forwarded-For", random_hex(8))
        .body(Full::new(body))
        .expect("request");
    handle(f.console.clone(), limits.clone(), peer, req)
        .await
        .expect("reply")
        .status()
}

#[tokio::test(start_paused = true)]
async fn bogus_polls_and_invalid_keys_leave_room_for_other_peers() {
    let mut f = fixture(FULL);
    capture(&mut f);
    let limits = Arc::new(Mutex::new(Limits::default()));
    let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let other = IpAddr::from([127, 0, 0, 2]);
    for (path, quota) in [(POLL, 150), (CREATE, 30)] {
        for _ in 0..quota {
            assert_eq!(
                request(&f, &limits, PEER, path).await,
                StatusCode::FORBIDDEN
            );
        }
        for _ in 0..600 {
            assert_eq!(
                request(&f, &limits, mapped, path).await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
    }
    let (_, key) = machine(&f.console);
    let ticket = f.console.start_connection(other).expect("ticket");
    f.console
        .decide_connection(&ticket.id, EMAIL, scope())
        .expect("approve");
    let poll = json!({"id": ticket.id, "secret": ticket.secret.as_str()});
    let create = json!({"key": key.as_str(), "services":["up"], "hours":1});
    for (path, body) in [(POLL, poll), (CREATE, create)] {
        assert_eq!(
            issue(&f, &limits, other, path, Bytes::from(body.to_string())).await,
            StatusCode::OK
        );
    }
    assert_eq!(request(&f, &limits, PEER, START).await, StatusCode::OK);
    tokio::time::advance(Duration::from_secs(60)).await;
    for path in [POLL, CREATE] {
        assert_eq!(
            request(&f, &limits, PEER, path).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn exhausted_invalid_budgets_do_not_block_authenticated_issuance_or_cleanup() {
    let f = fixture(FULL);
    let (_, key) = machine(&f.console);
    let token = f
        .console
        .run_session(&key, RunScope::Services(vec!["up".into()]))
        .expect("run");
    let limits = Arc::new(Mutex::new(Limits::default()));
    for peer in [PEER, IpAddr::from([127, 0, 0, 2])] {
        for (path, count) in [(CREATE, 30), (END, 60)] {
            for _ in 0..count {
                assert_eq!(
                    request(&f, &limits, peer, path).await,
                    StatusCode::FORBIDDEN
                );
            }
        }
    }
    for path in [RUN, END] {
        assert_eq!(
            request(&f, &limits, IpAddr::from([127, 0, 0, 3]), path).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let run = json!({"key":key.as_str(), "scope":{"services":["up"]}});
    assert_eq!(
        issue(&f, &limits, PEER, RUN, run.to_string().into()).await,
        StatusCode::OK
    );
    let end = json!({"token":token.as_str()});
    assert_eq!(
        issue(&f, &limits, PEER, END, end.to_string().into()).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        lock(&f.console.inner)
            .sessions
            .find_token(&token)
            .expect("session")
            .stopped
    );
}

#[tokio::test(start_paused = true)]
async fn connect_limits_charge_only_admitted_starts_and_bound_pending_pushes() {
    let mut f = fixture(FULL);
    let pushes = capture(&mut f);
    let limits = Arc::new(Mutex::new(Limits::default()));
    let start = |n| request(&f, &limits, IpAddr::from([127, 0, 0, n]), START);
    let minute = Duration::from_secs(60);
    for _ in 0..2 {
        assert_eq!(start(1).await, StatusCode::OK);
        assert_eq!(start(1).await, StatusCode::OK);
        assert_eq!(start(1).await, StatusCode::TOO_MANY_REQUESTS);
        tokio::time::advance(minute).await;
    }
    // Four pending for peer 1, but the minute budget has reset. Its rejected
    // starts must not count against the four available to other peers.
    for _ in 0..5 {
        assert_eq!(start(1).await, StatusCode::TOO_MANY_REQUESTS);
    }
    for pair in [[2, 3], [4, 5], [6, 7]] {
        for peer in pair {
            assert_eq!(start(peer).await, StatusCode::OK);
            assert_eq!(start(peer).await, StatusCode::OK);
        }
        assert_eq!(start(8).await, StatusCode::TOO_MANY_REQUESTS);
        tokio::time::advance(minute).await;
    }
    assert_eq!(lock(&pushes.0).len(), 16);
    // The oldest two requests are now five minutes old.
    assert_eq!(start(1).await, StatusCode::OK);
    assert_eq!(start(1).await, StatusCode::OK);
    assert_eq!(start(8).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(lock(&pushes.0).len(), 18);
}

fn restart(mut f: Fix) -> Fix {
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    f
}

fn machine(c: &Console) -> (String, Zeroizing<String>) {
    let key = c
        .create_machine(EMAIL, "worker", "lab".into(), vec!["up".into()], 2, 365)
        .expect("machine");
    (c.machines()[0].id.clone(), key)
}

#[tokio::test]
async fn emergency_pause_blocks_machine_issuance_and_retires_connection_tickets() {
    use crate::admin_api::SwitchAction::{Off, On};
    let mut f = fixture(FULL);
    capture(&mut f);
    let c = &f.console;
    let (_, key) = machine(c);
    let ticket = c.start_connection(PEER).expect("ticket");
    c.kill_switch(On, None, EMAIL).await.expect("pause");
    assert!(c.machine_session(&key, &["up".into()], 1).is_err());
    assert!(c.start_connection(PEER).is_err());
    c.kill_switch(Off, None, EMAIL).await.expect("resume");
    assert!(c.connection_code(&ticket.id).is_none());
    assert!(c.machine_session(&key, &["up".into()], 1).is_ok());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn process_tokens_are_not_bearers_and_restart_never_rebinds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = fixture(&FULL.replacen('{', "{\"intercept_https\":true,", 1));
    let c = &f.console;
    let (machine_id, key) = machine(c);
    let issue = || {
        c.bound_session(&key, RunScope::Services(vec!["up".into()]))
            .expect("bound run")
    };
    let (id, token) = issue();
    assert!(c.end_run(&token).is_err());
    assert!(c.set_hours(&id, EMAIL, 2).is_err());
    let request = |head: String, local| async move {
        let (mut client, server) = tokio::io::duplex(8192);
        client.write_all(head.as_bytes()).await.expect("request");
        client.shutdown().await.expect("shutdown");
        proxy::handle_stream(c, server, local)
            .await
            .expect("response");
        let mut response = String::new();
        client.read_to_string(&mut response).await.expect("read");
        response
    };
    for (target, header, status) in [
        (
            "GET http://api.example.com/v1/a",
            "Proxy-Authorization",
            407,
        ),
        ("GET /r/api.example.com/v1/a", "Authorization", 401),
        ("GET /mcp", "Authorization", 401),
        ("GET /mcp/up", "Authorization", 401),
        ("GET /.boopie/v1/session", "Proxy-Authorization", 407),
        ("CONNECT api.example.com:443", "Proxy-Authorization", 407),
    ] {
        let head = format!(
            "{target} HTTP/1.1\r\nHost: {HOST}\r\n{header}: Bearer {}\r\n\r\n",
            token.as_str()
        );
        let response = request(head, None).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} "))
                && !response.contains(token.as_str())
        );
    }
    let (expired, expired_token) = issue();
    lock(&c.inner)
        .sessions
        .update(&expired, |row| {
            row.ends_unix = unix_now();
            Ok(())
        })
        .expect("expire");
    let head = format!("GET http://{HOST}/v1/a HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let reply = request(head, Some(expired_token.as_str())).await;
    assert!(reply.contains("403") && !reply.contains(expired_token.as_str()));
    assert!(c.approvals().is_empty());
    let f = restart(f);
    assert!(f.console.session(&id).expect("bound record").stopped);
    assert!(f.console.session(&f.id).expect("ordinary record").open);
    let (_, fresh) = f
        .console
        .bound_session(&key, RunScope::Services(vec!["up".into()]))
        .expect("new run");
    f.console
        .change_machine(EMAIL, &machine_id, "revoke")
        .await
        .expect("revoke");
    assert!(
        lock(&f.console.inner)
            .sessions
            .find_proxy(&fresh, true)
            .is_none()
    );
    let audit = std::fs::read_to_string(f.state.join("audit.log")).expect("audit");
    for secret in [key, token, expired_token, fresh] {
        assert!(!audit.contains(secret.as_str()));
    }
}

#[tokio::test]
async fn run_scope_is_explicit_and_end_only_accepts_its_own_token() {
    let config = |names: &str| {
        FULL.replace(
            "\"services\":",
            &format!("\"run_services\":{names},\"services\":"),
        )
    };
    for invalid in [r#"["missing"]"#, r#"["up","up"]"#] {
        assert!(TrustConfig::parse(config(invalid).as_bytes()).is_err());
    }
    for raw in [FULL.to_owned(), config("[]"), config(r#"["up","other"]"#)] {
        let f = fixture(&raw);
        let (_, key) = machine(&f.console);
        assert!(f.console.run_session(&key, RunScope::VaultDefault).is_err());
        assert_eq!(f.console.sessions().0.len(), 1);
    }
    let f = fixture(&config(r#"["up"]"#));
    let c = &f.console;
    let (machine_id, key) = machine(c);
    let limits = Arc::new(Mutex::new(Limits::default()));
    for body in [
        json!({"key":key.as_str(), "scope":{"services":[]}}),
        json!({"key":key.as_str(), "scope":{"services":["up", "other"]}}),
        json!({"key":key.as_str(), "scope":"vault_default", "hours":2}),
    ] {
        assert_eq!(
            issue(&f, &limits, PEER, RUN, body.to_string().into()).await,
            StatusCode::FORBIDDEN
        );
    }
    let file = c.machine_session(&key, &["up".into()], 1).expect("file");
    let token = c.run_session(&key, RunScope::VaultDefault).expect("run");
    let other = c
        .run_session(&key, RunScope::VaultDefault)
        .expect("second run");
    let sid = {
        let inner = lock(&c.inner);
        let session = inner.sessions.find_token(&token).expect("stored");
        assert_eq!(session.services, ["up"]);
        assert_eq!(session.ends_unix - session.created_unix, 3600);
        assert!(!session.is_open(session.ends_unix));
        session.id.clone()
    };
    assert!(c.set_hours(&sid, EMAIL, 2).is_err());
    let window = held(c.start_request(&token, "POST", HOST, "/v1/more", "", b""));
    c.approve(
        &window.approval_id,
        EMAIL,
        ApproveMode::Window { minutes: 5 },
    )
    .expect("open window");
    assert_eq!(c.windows().len(), 1);
    let mut pending = held(c.start_request(&token, "GET", HOST, "/v1/a", "", b""));
    c.change_machine(EMAIL, &machine_id, "pause")
        .await
        .expect("pause");
    assert!(c.run_session(&key, RunScope::VaultDefault).is_err());
    for _ in 0..30 {
        request(&f, &limits, PEER, CREATE).await;
    }
    assert_eq!(
        request(&f, &limits, PEER, RUN).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    for body in [
        json!({"token":file.as_str()}),
        json!({"token":f.token}),
        json!({"token":other.as_str(),"id":sid}),
    ] {
        assert_eq!(
            issue(&f, &limits, PEER, END, body.to_string().into()).await,
            StatusCode::FORBIDDEN
        );
    }
    for _ in 0..2 {
        let body = json!({"token":token.as_str()});
        assert_eq!(
            issue(&f, &limits, PEER, END, body.to_string().into()).await,
            StatusCode::NO_CONTENT
        );
    }
    assert!(pending.rx.try_recv().expect("cancelled").is_none());
    assert!(c.windows().is_empty());
    assert!(c.session(&sid).expect("ended").stopped);
    assert_eq!(c.sessions().0.len(), 3);
    let log = std::fs::read_to_string(f.state.join("audit.log")).expect("audit");
    for secret in [&key, &file, &token, &other] {
        assert!(!log.contains(secret.as_str()));
    }
}

async fn machine_page(f: &Fix) -> String {
    text(send(&f.console, get("/machines")).await).await
}

#[tokio::test]
async fn machine_seen_times_follow_issuance_not_creation_views_or_retention() {
    use crate::util::rfc3339;
    let mut f = fixture(FULL);
    let (id, key) = machine(&f.console);
    let up = ["up".into()];
    assert!(f.console.machine_session(&key, &up, 3).is_err());
    let html = machine_page(&f).await;
    assert!(html.contains(&format!("Machine ID: <code>{id}</code>")));
    assert!(html.contains("worker (active)") && html.contains("Never used"));
    f = restart(f);
    assert!(machine_page(&f).await.contains("Never used"));
    f.console.machine_session(&key, &up, 1).expect("issue");
    let t = session_file(&f)["sessions"][1]["created_unix"]
        .as_u64()
        .expect("time");
    let seen = |first, last| {
        format!(
            "First seen: {} · Last seen: {}",
            rfc3339(first),
            rfc3339(last)
        )
    };
    assert!(machine_page(&f).await.contains(&seen(t, t)));
    assert!(
        lock(&f.console.inner)
            .sessions
            .purge(t + 8 * 86400)
            .expect("purge")
    );
    f = restart(f);
    assert!(f.console.sessions().0.is_empty());
    assert!(machine_page(&f).await.contains(&seen(t, t)));

    // Move the persisted history back without waiting for the wall clock.
    let path = f.state.join("machines.json");
    let mut data: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("state")).expect("json");
    let m = &mut data["machines"][0];
    m["created"] = json!(t - 60);
    m["expires"] = json!(t + 86400);
    m["usage"]["issued"] = json!({"first": t - 50, "last": t - 40});
    write_private(&path, &serde_json::to_vec(&data).expect("serialize"));
    f = restart(f);
    f.console.audit.fail_next_append(0);
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert!(machine_page(&f).await.contains(&seen(t - 50, t - 40)));
    f.console
        .machine_session(&key, &up, 1)
        .expect("issue again");
    let last = session_file(&f)["sessions"][0]["created_unix"]
        .as_u64()
        .expect("time");
    f = restart(f);
    assert!(machine_page(&f).await.contains(&seen(t - 50, last)));
}

#[tokio::test]
async fn backward_clock_step_preserves_machine_history_and_lifetime_limits() {
    use crate::util::rfc3339;
    for legacy in [false, true] {
        let mut f = fixture(FULL);
        let (_, key) = machine(&f.console);
        let path = f.state.join("machines.json");
        let mut data: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("state")).expect("json");
        let now = unix_now();
        let first = (!legacy).then_some(now);
        let last = now + 600;
        data["machines"][0]["usage"] = json!({"issued": {"first": first, "last": last}});
        write_private(&path, &serde_json::to_vec(&data).expect("serialize"));
        f = restart(f);
        f.console
            .machine_session(&key, &["up".into()], 1)
            .expect("still valid");
        f = restart(f);
        let page = machine_page(&f).await;
        assert!(page.contains(&format!(
            "First seen: {} · Last seen: {}",
            first.map(rfc3339).unwrap_or_else(|| "unknown".into()),
            rfc3339(last)
        )));
        assert!(f.console.machine_session(&key, &["up".into()], 3).is_err());
    }
}

#[tokio::test]
async fn legacy_keys_never_claim_a_known_first_use() {
    let mut f = fixture(FULL);
    let (_, key) = machine(&f.console);
    let path = f.state.join("machines.json");
    let mut data: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("state")).expect("json");
    data["machines"][0]
        .as_object_mut()
        .expect("machine")
        .remove("usage");
    write_private(&path, &serde_json::to_vec(&data).expect("serialize"));
    f = restart(f);
    assert!(
        machine_page(&f)
            .await
            .contains("First seen: unknown · Last seen: unknown")
    );
    f.console
        .machine_session(&key, &["up".into()], 1)
        .expect("issue");
    f = restart(f);
    let html = machine_page(&f).await;
    assert!(html.contains("First seen: unknown") && !html.contains("Last seen: unknown"));
}

#[tokio::test]
async fn failed_machine_save_neither_issues_a_session_nor_reports_a_revoke() {
    let f = fixture(FULL);
    let (id, key) = machine(&f.console);
    let before = session_file(&f);
    std::fs::create_dir(f.state.join(".machines.json.tmp")).expect("block save");
    assert!(f.console.machine_session(&key, &["up".into()], 1).is_err());
    assert_eq!(session_file(&f), before);
    assert_eq!(f.console.sessions().0.len(), 1);
    let html = machine_page(&f).await;
    assert!(html.contains("Never used"));
    let path = format!("/machines/{id}/revoke");
    let body = format!("csrf={}", csrf_for(&html, &path));
    let resp = send(&f.console, post(&path, true, true, &body)).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error = text(resp).await;
    assert!(!error.contains(key.as_str()) && !error.contains(&sessions::hash_token(&key)));
    assert!(events(&audit(&f), "machine_change").is_empty());
    assert_eq!(events(&audit(&f), "session_create").len(), 1);
    assert!(machine_page(&f).await.contains(&id));
}

#[tokio::test]
async fn revoke_form_cancels_only_its_children_and_never_displays_credentials() {
    let mut f = fixture(FULL);
    let pushes = capture(&mut f);
    let (id, key) = machine(&f.console);
    let c = &f.console;
    let token = c.machine_session(&key, &["up".into()], 1).expect("issue");
    for session in [token.as_str(), &f.token] {
        let hold = held(c.start_request(session, "GET", HOST, "/v1/a", "", b""));
        c.approve(&hold.approval_id, EMAIL, ApproveMode::Window { minutes: 5 })
            .expect("approve");
    }
    let mut pending = held(c.start_request(&token, "POST", HOST, "/v1/a", "", b""));
    let other = held(start(&f, "POST", "/v1/a"));
    let path = format!("/machines/{id}/revoke");
    let mut surfaces = machine_page(&f).await;
    let body = format!("csrf={}", csrf_for(&surfaces, &path));
    assert_eq!(
        status(c, post(&path, true, false, &body)).await,
        StatusCode::FORBIDDEN
    );
    let mut wrong = post(&path, true, true, &body);
    wrong
        .headers_mut()
        .insert(APPROVER_HEADER, "other".parse().expect("header"));
    assert_eq!(status(c, wrong).await, StatusCode::FORBIDDEN);
    assert_eq!(c.windows().len(), 2);
    let form = |page: &str| {
        post(
            &path,
            true,
            true,
            &format!("csrf={}", csrf_for(page, &path)),
        )
    };
    let stale = form(&machine_page(&f).await);
    assert_eq!(
        status(c, form(&machine_page(&f).await)).await,
        StatusCode::SEE_OTHER
    );
    assert!(matches!(pending.rx.try_recv(), Ok(None)));
    assert_eq!(c.windows().len(), 1);
    assert_eq!(c.windows()[0].session_id, f.id);
    assert_eq!(
        c.approval(&other.approval_id).expect("unrelated").state,
        ApprovalState::Waiting
    );
    let (new_id, _) = machine(c);
    let response = send(c, stale).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    surfaces.push_str(&text(response).await);
    let page = machine_page(&f).await;
    assert!(page.contains(&new_id) && !page.contains(&id));
    surfaces.push_str(&page);
    surfaces.push_str(&format!("{:?}{:?}", audit(&f), lock(&pushes.0)));
    for value in [key.as_str(), token.as_str(), &f.token, "up-value"] {
        assert!(!surfaces.contains(value) && !surfaces.contains(&sessions::hash_token(value)));
    }
}

#[test]
fn machine_list_and_revoke_process_logs_are_credential_free() {
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "revoke_form_cancels_only_its_children",
            "failed_machine_save_neither_issues",
            "machine_revoke_timeout_after_pruning",
            "machine_revoke_cancels_a_registered_send",
            "machine_revoke_drains_only_its_session_bound",
            "revoking_a_renamed_fingerprint",
            "--nocapture",
        ])
        .output()
        .expect("run machine form tests");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("6 passed"));
    for stream in [output.stdout, output.stderr] {
        let text = String::from_utf8_lossy(&stream);
        assert!(
            !text.contains("bmk_") && !text.contains("up-value") && !text.contains("value-foo")
        );
        // Session tokens and both stored hashes are 64 hex characters.
        assert!(
            !stream
                .windows(64)
                .any(|w| w.iter().all(u8::is_ascii_hexdigit))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn machine_revoke_timeout_after_pruning_is_incomplete_but_stays_revoked() {
    use crate::admin_api::SwitchAction::On;
    let mut f = fixture(FULL);
    let c = &f.console;
    let (id, key) = machine(c);
    let token = c.machine_session(&key, &["up".into()], 1).expect("issue");
    let sid = lock(&c.inner)
        .sessions
        .find_token(&token)
        .expect("child")
        .id
        .clone();
    c.grant(&sid, EMAIL, "up", Some("read".into()), Permission::Always)
        .expect("grant");
    let forward = forwarded(c.start_request(&token, "GET", HOST, "/v1/a", "", b""));
    let permit = c
        .dispatch_permit(&forward, "GET", "/v1/a")
        .expect("registered");
    c.stop_session(&sid, EMAIL).expect("stop");
    lock(&c.inner)
        .sessions
        .purge(unix_now() + 8 * 86400)
        .expect("prune");
    assert!(c.session(&sid).is_none());
    let path = format!("/machines/{id}/revoke");
    let body = format!("csrf={}", csrf_for(&machine_page(&f).await, &path));
    let response = send(c, post(&path, true, true, &body)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error = text(response).await;
    assert!(error.contains("Drain incomplete"));
    let log = audit(&f);
    assert_eq!(events(&log, "machine_revoke_incomplete").len(), 1);
    assert!(events(&log, "machine_change").is_empty());
    for marker in [key.as_str(), token.as_str(), "up-value"] {
        assert!(!error.contains(marker) && !format!("{log:?}").contains(marker));
    }
    assert!(permit.revoked());
    assert!(c.machine_session(&key, &["up".into()], 1).is_err());
    // A timed-out machine drain must not make the global switch lose track
    // of a send. Cancelling its future drops both guards.
    {
        let pause = c.kill_switch(On, None, EMAIL);
        tokio::pin!(pause);
        tokio::select! {
            biased;
            _ = &mut pause => panic!("global pause missed registered send"),
            _ = std::future::ready(()) => {}
        }
        drop(permit);
        assert!(pause.await.expect("drained").paused);
    }
    f = restart(f);
    assert!(f.console.machines().is_empty());
    assert!(f.console.session(&sid).is_none());
}

#[tokio::test]
async fn ceiling_survives_edits_policy_checks_and_revocation_across_restarts() {
    let mut f = fixture(FULL);
    let (id, key) = machine(&f.console);
    let up = ["up".into()];
    let other = ["other".into()];
    for (services, hours) in [(&up[..], 0), (&up, 3), (&other, 1), (&[], 1)] {
        assert!(f.console.machine_session(&key, services, hours).is_err());
    }
    assert!(f.console.machine_session(&f.token, &up, 1).is_err());
    let token = f
        .console
        .machine_session(&key, &up, 2)
        .expect("within ceiling");
    let hold = held(
        f.console
            .start_request(&token, "GET", HOST, "/v1/a", "", b""),
    );
    let sid = &lock(&f.console.inner).pending[&hold.approval_id]
        .session_id
        .clone();
    assert!(f.console.take_reveal(sid, EMAIL).is_none());
    assert!(f.console.add_services(sid, EMAIL, &other).is_err());
    assert!(
        f.console
            .grant(sid, EMAIL, "other", None, Permission::Always)
            .is_err()
    );
    assert!(f.console.set_hours(sid, EMAIL, 3).is_err());
    f.console
        .change_machine(EMAIL, &id, "pause")
        .await
        .expect("pause");
    f = restart(f);
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert!(f.console.session(sid).expect("session").open);
    f.console
        .change_machine(EMAIL, &id, "resume")
        .await
        .expect("resume");
    let second = f
        .console
        .machine_session(&key, &up, 1)
        .expect("resume issued");
    f.console
        .change_machine(EMAIL, &id, "revoke")
        .await
        .expect("revoke");
    f = restart(f);
    assert!(
        f.console
            .change_machine(EMAIL, &id, "resume")
            .await
            .is_err()
    );
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert!(f.console.session(sid).is_none(), "revocation freed the row");
    for token in [token, second] {
        assert!(matches!(
            f.console
                .start_request(&token, "GET", HOST, "/v1/a", "", b""),
            Start::Stop(_)
        ));
    }
    assert!(f.console.session(&f.id).expect("unrelated").open);
    let (new_id, _) = machine(&f.console);
    assert_ne!(new_id, id);
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert_eq!(events(&audit(&f), "machine_change").len(), 3);
}

#[tokio::test]
async fn machine_capacity_isolated_across_restart_recycles_closed_slots_and_reclaims_on_revoke() {
    let mut f = fixture(FULL);
    let (id, key) = machine(&f.console);
    let up = ["up".to_string()];
    for _ in 0..sessions::PER_MACHINE {
        f.console.machine_session(&key, &up, 1).expect("issue");
    }
    f = restart(f);
    let c = &f.console;
    assert!(c.machine_session(&key, &up, 1).is_err());
    let other = c
        .create_machine(EMAIL, "other-worker", "lab".into(), up.to_vec(), 2, 90)
        .expect("other");
    c.machine_session(&other, &up, 1).expect("other machine");
    c.create_session("interactive", EMAIL, "lab", &up, 1)
        .expect("operator");
    let children = || {
        lock(&c.inner)
            .sessions
            .list()
            .iter()
            .filter(|s| s.machine_id.as_ref() == Some(&id))
            .map(|s| s.id.clone())
            .collect::<Vec<_>>()
    };
    c.stop_session(&children()[0], EMAIL).expect("end");
    c.machine_session(&key, &up, 1).expect("reuse stopped row");
    assert_eq!(children().len(), sessions::PER_MACHINE);
    c.stop_session(&children()[0], EMAIL).expect("end");
    c.change_machine(EMAIL, &id, "revoke")
        .await
        .expect("revoke");
    assert!(children().is_empty());
    assert_eq!(c.sessions().0.len(), 3, "other sessions remained open");
}

#[test]
fn machines_cannot_consume_the_interactive_reserve() {
    let f = fixture(FULL);
    let c = &f.console;
    let (_, key) = machine(c);
    let up = ["up".into()];
    let config = c.config();
    let sessions = (0..180)
        .map(|_| {
            sessions::new_session(&config, "active", EMAIL, "lab", &up, 1, unix_now())
                .expect("row")
                .0
        })
        .collect();
    lock(&c.inner).sessions.replace_all(sessions).expect("fill");
    assert!(c.machine_session(&key, &up, 1).is_err());
    c.create_session("human", EMAIL, "lab", &up, 1)
        .expect("interactive slot");
}

#[tokio::test]
async fn expiry_is_absolute_and_an_expired_key_cannot_resume() {
    let mut f = fixture(FULL);
    let up = vec!["up".into()];
    for days in [0, 366] {
        assert!(
            f.console
                .create_machine(EMAIL, "build", "lab".into(), up.clone(), 1, days)
                .is_err()
        );
    }
    let (id, key) = machine(&f.console);
    let path = f.state.join("machines.json");
    let mut data: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("file")).expect("json");
    for expires in [unix_now() + 300, unix_now() - 1] {
        data["machines"][0]["created"] = json!(expires - 86400);
        data["machines"][0]["expires"] = json!(expires);
        data["machines"][0]["paused"] = json!(expires <= unix_now());
        write_private(&path, &serde_json::to_vec(&data).expect("serialize"));
        f = restart(f);
        assert!(f.console.machine_session(&key, &up, 1).is_err());
        let run = f.console.run_session(&key, RunScope::Services(up.clone()));
        if expires > unix_now() {
            let token = run.expect("shortened run");
            let inner = lock(&f.console.inner);
            assert_eq!(
                inner.sessions.find_token(&token).expect("stored").ends_unix,
                expires
            );
            drop(inner);
            f.console.end_run(&token).expect("end");
        } else {
            assert!(run.is_err());
        }
    }
    assert!(
        f.console
            .change_machine(EMAIL, &id, "resume")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_audit_failure_does_not_create_an_identity_or_session() {
    let f = fixture(FULL);
    f.console.audit.fail_next_append(0);
    assert!(
        f.console
            .create_machine(EMAIL, "worker", "lab".into(), vec!["up".into()], 1, 90)
            .is_err()
    );
    assert!(f.console.machines().is_empty());
    let (id, key) = machine(&f.console);
    f.console.audit.fail_next_append(0);
    assert!(f.console.machine_session(&key, &["up".into()], 1).is_err());
    assert_eq!(f.console.sessions().0.len(), 1);
    f.console
        .change_machine(EMAIL, &id, "pause")
        .await
        .expect("pause");
    f.console.audit.fail_next_append(0);
    assert!(
        f.console
            .change_machine(EMAIL, &id, "resume")
            .await
            .is_err()
    );
    assert!(f.console.machines()[0].paused);
    f.console.audit.fail_next_append(0);
    f.console
        .change_machine(EMAIL, &id, "revoke")
        .await
        .expect("revocation must remain possible");
    assert!(f.console.machines().is_empty());
}

#[tokio::test]
async fn racing_revocation_leaves_no_live_machine_session() {
    let f = fixture(FULL);
    let (id, key) = machine(&f.console);
    let issuer = f.console.clone();
    let issue = std::thread::spawn(move || {
        let _ = issuer.machine_session(&key, &["up".into()], 1);
    });
    f.console
        .change_machine(EMAIL, &id, "revoke")
        .await
        .expect("revoke");
    issue.join().expect("issuer");
    assert_eq!(f.console.sessions().0.len(), 1);
}

#[derive(Default)]
struct Capture(Mutex<Vec<Push>>);
impl Notifier for Capture {
    fn send(&self, push: Push) {
        lock(&self.0).push(push);
    }
}
fn capture(f: &mut Fix) -> Arc<Capture> {
    let notifier = Arc::new(Capture::default());
    Arc::get_mut(&mut f.console).expect("exclusive").notifier = Some(notifier.clone());
    notifier
}
fn scope() -> Option<Scope> {
    Some(Scope {
        vault: "lab".into(),
        services: vec!["other".into()],
        hours: 1,
    })
}

#[tokio::test]
async fn connect_needs_a_gated_decision_and_a_separate_one_use_secret() {
    let mut f = fixture(FULL);
    let notifier = capture(&mut f);
    let ticket = f.console.start_connection(PEER).expect("ticket");
    let id = &ticket.id;
    let path = format!("/connect/{id}");
    let approve = format!("{path}/approve");
    let html = text(send(&f.console, get(&path)).await).await;
    assert!(html.contains(&ticket.code));
    let csrf = csrf_for(&html, &approve);
    let body = format!("csrf={csrf}&service=lab/other&hours=1");
    for req in [
        post(&approve, false, true, &body),
        post(&approve, true, false, &body),
        post(&format!("{path}/deny"), true, true, &body),
    ] {
        assert_eq!(status(&f.console, req).await, StatusCode::FORBIDDEN);
    }
    assert!(
        f.console
            .poll_connection(id, &ticket.secret)
            .expect("waiting")
            .is_none()
    );
    f.console
        .decide_connection(id, EMAIL, scope())
        .expect("approval");
    assert!(f.console.decide_connection(id, EMAIL, None).is_err());
    assert!(f.console.poll_connection(id, &ticket.code).is_err());
    assert!(f.console.poll_connection(id, id).is_err());
    let token = f
        .console
        .poll_connection(id, &ticket.secret)
        .expect("redeem")
        .expect("token");
    assert!(f.console.poll_connection(id, &ticket.secret).is_err());
    assert_eq!(f.console.sessions().0.len(), 2);
    let stored = session_file(&f);
    assert_eq!(stored["sessions"][1]["services"], json!(["other"]));
    let log = format!("{:?}{:?}{stored}{html}", audit(&f), lock(&notifier.0));
    assert!(!log.contains(ticket.secret.as_str()) && !log.contains(token.as_str()));
}

#[tokio::test(start_paused = true)]
async fn an_approved_but_unclaimed_connection_expires_without_a_session() {
    let mut f = fixture(FULL);
    capture(&mut f);
    let ticket = f.console.start_connection(PEER).expect("ticket");
    f.console
        .decide_connection(&ticket.id, EMAIL, scope())
        .expect("approve");
    tokio::time::advance(Duration::from_secs(300)).await;
    assert!(
        f.console
            .poll_connection(&ticket.id, &ticket.secret)
            .is_err()
    );
    assert_eq!(f.console.sessions().0.len(), 1);
    assert_eq!(events(&audit(&f), "connect_expire").len(), 1);
}

#[tokio::test]
async fn machine_forms_bind_each_action_and_approver_and_default_to_ninety_days() {
    let f = fixture(FULL);
    let html = text(send(&f.console, get("/machines")).await).await;
    let csrf = csrf_for(&html, "/machines");
    let body = format!("csrf={csrf}&name=worker&service=lab/up&hours=1");
    assert_eq!(
        status(&f.console, post("/machines", true, true, &body)).await,
        StatusCode::OK
    );
    let machine = f.console.machines().remove(0);
    assert!((90 * 86400 - 5..=90 * 86400).contains(&(machine.expires - unix_now())));
    let base = format!("/machines/{}", machine.id);
    let html = text(send(&f.console, get("/machines")).await).await;
    let csrf = csrf_for(&html, &format!("{base}/pause"));
    let wrong = post(
        &format!("{base}/revoke"),
        true,
        true,
        &format!("csrf={csrf}"),
    );
    assert_eq!(status(&f.console, wrong).await, StatusCode::FORBIDDEN);
    for action in ["pause", "resume", "revoke"] {
        let html = text(send(&f.console, get("/machines")).await).await;
        let path = format!("{base}/{action}");
        let csrf = csrf_for(&html, &path);
        let req = || post(&path, true, true, &format!("csrf={csrf}"));
        assert_eq!(status(&f.console, req()).await, StatusCode::SEE_OTHER);
        assert_eq!(status(&f.console, req()).await, StatusCode::FORBIDDEN);
    }
    assert!(f.console.machines().is_empty());
}

#[test]
fn trust_reload_and_restart_invalidate_pending_redemptions() {
    let mut f = fixture(FULL);
    capture(&mut f);
    let key = f
        .console
        .create_machine(EMAIL, "build", "lab".into(), vec!["other".into()], 1, 90)
        .expect("key");
    let ticket = f.console.start_connection(PEER).expect("ticket");
    f.console
        .decide_connection(&ticket.id, EMAIL, scope())
        .expect("approve");
    std::fs::write(&f.config_path, REDUCED).expect("reduce");
    f.console.reload(EMAIL).expect("reload");
    assert!(
        f.console
            .poll_connection(&ticket.id, &ticket.secret)
            .is_err()
    );
    assert!(
        f.console
            .machine_session(&key, &["other".into()], 1)
            .is_err()
    );
    let ticket = f.console.start_connection(PEER).expect("ticket");
    f = restart(f);
    assert!(
        f.console
            .poll_connection(&ticket.id, &ticket.secret)
            .is_err()
    );
    assert_eq!(f.console.sessions().0.len(), 1);
}
