//! A real `RemoteClient` (what `aac run` uses) against the broker, through an
//! in-memory relay. No network.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aac_broker::broker::{Broker, Status};
use aac_broker::config::Settings;
use aac_broker::push::{Notifier, Recorder};
use aac_broker::{relay, secrets, util, web};
use aac_broker_server::server::body::RequestBody;
use ap_client::{
    ClientError, CredentialQuery, IdentityFingerprint, IdentityProvider, MemoryConnectionStore,
    MemoryIdentityProvider, ProxyClient, Psk, RemoteClient, RemoteClientHandle,
};
use ap_proxy_client::IncomingMessage;
use ap_proxy_protocol::{IdentityKeyPair, RendezvousCode};
use async_trait::async_trait;
use base64::Engine;
use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use tokio::sync::mpsc;
use tower::ServiceExt;

const ITEM: &str = "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37";
const EMAIL: &str = "approver@example.com";
const ORIGIN: &str = "https://aac.example.com";

type Sent = (IdentityFingerprint, IdentityFingerprint, Vec<u8>);

/// Routes messages by destination fingerprint, like the relay, and records
/// them. `inject` sends with any source, as a malicious relay could.
#[derive(Clone, Default)]
struct Hub {
    peers: Arc<Mutex<HashMap<IdentityFingerprint, mpsc::UnboundedSender<IncomingMessage>>>>,
    sent: Arc<Mutex<Vec<Sent>>>,
}

impl Hub {
    fn inject(
        &self,
        source: IdentityFingerprint,
        destination: IdentityFingerprint,
        payload: Vec<u8>,
    ) {
        self.sent
            .lock()
            .expect("lock")
            .push((source, destination, payload.clone()));
        if let Some(tx) = self.peers.lock().expect("lock").get(&destination) {
            let _ = tx.send(IncomingMessage::Send {
                source,
                destination,
                payload,
            });
        }
    }

    fn client(&self) -> MockProxy {
        MockProxy {
            hub: self.clone(),
            me: None,
        }
    }

    /// Message types `from` sent to `to`, after the first `skip` messages.
    fn types_sent(
        &self,
        from: IdentityFingerprint,
        to: IdentityFingerprint,
        skip: usize,
    ) -> Vec<String> {
        self.sent.lock().expect("lock")[skip..]
            .iter()
            .filter(|(s, d, _)| *s == from && *d == to)
            .filter_map(|(_, _, p)| serde_json::from_slice::<serde_json::Value>(p).ok())
            .filter_map(|v| v["type"].as_str().map(str::to_owned))
            .collect()
    }

    fn count(&self) -> usize {
        self.sent.lock().expect("lock").len()
    }
}

struct MockProxy {
    hub: Hub,
    me: Option<IdentityFingerprint>,
}

#[async_trait]
impl ProxyClient for MockProxy {
    async fn connect(
        &mut self,
        identity: IdentityKeyPair,
    ) -> Result<mpsc::UnboundedReceiver<IncomingMessage>, ClientError> {
        let fp = identity.identity().fingerprint();
        let (tx, rx) = mpsc::unbounded_channel();
        self.hub.peers.lock().expect("lock").insert(fp, tx);
        self.me = Some(fp);
        Ok(rx)
    }

    async fn request_rendezvous(&self) -> Result<(), ClientError> {
        Err(ClientError::ConnectionFailed("not in this test".into()))
    }

    async fn request_identity(&self, _code: RendezvousCode) -> Result<(), ClientError> {
        Err(ClientError::ConnectionFailed("not in this test".into()))
    }

    async fn send_to(
        &self,
        fingerprint: IdentityFingerprint,
        data: Vec<u8>,
    ) -> Result<(), ClientError> {
        let me = self.me.ok_or(ClientError::NotInitialized)?;
        self.hub.inject(me, fingerprint, data);
        Ok(())
    }

    async fn disconnect(&mut self) -> Result<(), ClientError> {
        Ok(())
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("aac-broker-tests")
        .join(format!("{name}-{}", util::random_hex(8)));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

struct Setup {
    broker: Arc<Broker>,
    hub: Hub,
    broker_fp: IdentityFingerprint,
    psk: Psk,
    secret: String,
    dir: PathBuf,
    push: Arc<Recorder>,
}

async fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..500 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn start() -> Setup {
    let dir = temp_dir("e2e");
    // Generated per run; not a real token.
    let secret = format!("0.{}", util::random_hex(16));
    let item = secrets::parse_items(
        format!(
            r#"{{"{ITEM}": {{"label": "example item (e2e)", "fields": {{"password": "{secret}"}}}}}}"#
        )
        .as_bytes(),
    )
    .expect("items");
    let psk = Psk::generate();
    let psks =
        secrets::parse_psks(format!(r#"{{"mac": "{}"}}"#, psk.to_hex()).as_bytes()).expect("psks");
    let identity = IdentityKeyPair::generate();
    let broker_fp = identity.identity().fingerprint();
    let push = Arc::new(Recorder::default());
    let broker = Broker::new(
        Settings::new(ORIGIN),
        item,
        vec!["mac".into()],
        &broker_fp,
        &dir,
        Arc::clone(&push) as Arc<dyn Notifier>,
    )
    .expect("broker");
    let hub = Hub::default();
    let factory: relay::ProxyFactory = {
        let hub = hub.clone();
        Box::new(move || Box::new(hub.client()))
    };
    tokio::spawn(relay::run(Arc::clone(&broker), identity, psks, factory));
    let b = Arc::clone(&broker);
    wait_for("relay", move || b.relay_up()).await;
    Setup {
        broker,
        hub,
        broker_fp,
        psk,
        secret,
        dir,
        push,
    }
}

async fn requester(s: &Setup) -> (RemoteClient, IdentityFingerprint, RemoteClientHandle) {
    let id = MemoryIdentityProvider::new();
    let fp = id.fingerprint().await;
    let handle = RemoteClient::connect(
        Box::new(id),
        Box::new(MemoryConnectionStore::new()),
        Box::new(s.hub.client()),
    )
    .await
    .expect("requester connects");
    let client = handle.client.clone();
    client
        .pair_with_psk(s.psk.clone(), s.broker_fp)
        .await
        .expect("PSK pairing");
    (client, fp, handle)
}

fn waiting_id(b: &Broker) -> Option<String> {
    b.overview()
        .requests
        .into_iter()
        .find(|r| r.status == Status::Waiting)
        .map(|r| r.id)
}

async fn approve_on_page(b: &Arc<Broker>, id: &str) {
    let app = web::router(Arc::clone(b));
    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/r/{id}"))
                .header(web::APPROVER_HEADER, EMAIL)
                .body(RequestBody::new(Empty::<Bytes>::new()))
                .expect("request"),
        )
        .await
        .expect("infallible");
    let html = String::from_utf8(
        page.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf-8");
    let at = html
        .find(&format!("action=\"/r/{id}/approve\""))
        .expect("approve form");
    let rest = &html[at..];
    let v = rest.find("name=\"csrf\" value=\"").expect("token") + 19;
    let token = &rest[v..v + rest[v..].find('"').expect("quote")];
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/r/{id}/approve"))
                .header(web::APPROVER_HEADER, EMAIL)
                .header(header::ORIGIN, ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(RequestBody::new(Full::new(Bytes::from(format!(
                    "csrf={token}&mode=once"
                )))))
                .expect("request"),
        )
        .await
        .expect("infallible");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
}

fn audit_events(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["event"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn psk_pairing_request_and_approval_release_the_credential() {
    let s = start().await;
    let (client, fp, _handle) = requester(&s).await;
    let query = CredentialQuery::Id(format!("{ITEM}::e2e test"));
    let task = tokio::spawn(async move {
        client
            .request_credential(&query, Some(Duration::from_secs(30)))
            .await
    });

    let b = Arc::clone(&s.broker);
    wait_for("a waiting request", move || waiting_id(&b).is_some()).await;
    let id = waiting_id(&s.broker).expect("waiting");
    let view = s.broker.request_view(&id).expect("view");
    assert_eq!(view.requester, "mac");
    assert_eq!(view.fp_hex, util::fp_hex(&fp));
    assert_eq!(view.reason, "e2e test");

    approve_on_page(&s.broker, &id).await;
    let cred = task.await.expect("task").expect("credential released");
    assert_eq!(
        cred.password.as_deref().map(|p| p.as_str()),
        Some(s.secret.as_str())
    );
    assert_eq!(cred.credential_id.as_deref(), Some(ITEM));

    let dir = s.dir.clone();
    wait_for("release audit", move || {
        audit_events(&dir).contains(&"release".to_string())
    })
    .await;
    let events = audit_events(&s.dir);
    for e in ["pairing", "request", "approve", "release"] {
        assert!(events.contains(&e.to_string()), "missing {e}: {events:?}");
    }
    assert!(
        s.push
            .take()
            .iter()
            .any(|p| p.title == "New aac pairing: mac")
    );
    let log = std::fs::read_to_string(s.dir.join("audit.log")).expect("audit");
    assert!(!log.contains(&s.secret));
}

#[tokio::test]
async fn request_without_reason_or_for_another_item_is_denied_at_once() {
    let s = start().await;
    let (client, _fp, _handle) = requester(&s).await;
    for id in [
        ITEM.to_string(),
        format!("{ITEM}::"),
        "other-item::reason".to_string(),
    ] {
        let started = std::time::Instant::now();
        let err = client
            .request_credential(
                &CredentialQuery::Id(id.clone()),
                Some(Duration::from_secs(30)),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{id} was served"));
        assert!(err.to_string().contains("denied"), "{id}: {err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{id} was not denied at once"
        );
    }
    assert!(waiting_id(&s.broker).is_none());
}

#[tokio::test]
async fn every_run_re_pairs_with_the_psk() {
    let s = start().await;
    let (client, _fp, _handle) = requester(&s).await;
    // A second handshake from the same requester, as each `aac run` with AAC_TOKEN does.
    client
        .pair_with_psk(s.psk.clone(), s.broker_fp)
        .await
        .expect("second PSK handshake");
    let query = CredentialQuery::Id(format!("{ITEM}::second run"));
    let task = tokio::spawn(async move {
        client
            .request_credential(&query, Some(Duration::from_secs(30)))
            .await
    });
    let b = Arc::clone(&s.broker);
    wait_for("a waiting request", move || waiting_id(&b).is_some()).await;
    let id = waiting_id(&s.broker).expect("waiting");
    approve_on_page(&s.broker, &id).await;
    assert!(task.await.expect("task").is_ok());
    // One pairing push, not one per handshake.
    assert_eq!(
        s.push
            .take()
            .iter()
            .filter(|p| p.title.contains("pairing"))
            .count(),
        1
    );
}

fn handshake_init(psk_id: Option<String>) -> Vec<u8> {
    let mut hs = ap_noise::InitiatorHandshake::new();
    let packet = hs.send_start().expect("handshake start");
    let data = base64::engine::general_purpose::STANDARD.encode(packet.encode().expect("encode"));
    let mut msg = serde_json::json!({
        "type": "handshake-init",
        "data": data,
        "ciphersuite": "ClassicalNNpsk2_25519_XChaCha20Poly1035",
    });
    if let Some(id) = psk_id {
        msg["psk_id"] = serde_json::Value::String(id);
    }
    serde_json::to_vec(&msg).expect("json")
}

#[tokio::test]
async fn a_relay_cannot_pose_as_a_paired_requester() {
    let s = start().await;
    let (client, fp, _handle) = requester(&s).await;
    // Make the requester known: one request, denied.
    let _ = client
        .request_credential(
            &CredentialQuery::Id(ITEM.into()),
            Some(Duration::from_secs(30)),
        )
        .await;
    assert_eq!(s.broker.overview().pairings.len(), 1);

    // The relay forges a handshake in the requester's name without the PSK:
    // with no PSK at all, and with a PSK ID nobody was issued.
    for psk_id in [None, Some(Psk::generate().id())] {
        let mark = s.hub.count();
        s.hub
            .inject(fp, s.broker_fp, handshake_init(psk_id.clone()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let replies = s.hub.types_sent(s.broker_fp, fp, mark);
        assert!(
            !replies.contains(&"handshake-response".to_string()),
            "broker answered a forged handshake (psk_id {psk_id:?})"
        );
    }

    // The real requester, with its PSK, is still answered.
    let mark = s.hub.count();
    client
        .pair_with_psk(s.psk.clone(), s.broker_fp)
        .await
        .expect("PSK handshake");
    assert!(
        s.hub
            .types_sent(s.broker_fp, fp, mark)
            .contains(&"handshake-response".to_string())
    );
}

// ---- boopie: the agent commands, as the real binary, against a running proxy ----

mod agent_commands {
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::process::{Output, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aac_broker::console::{Console, OpenOpts, TrustConfig, serve_proxy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::temp_dir;

    const CREDENTIAL: &str = "e2e-credential-canary";

    fn write_private(path: &Path, text: &str) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("file");
        writeln!(file, "{text}").expect("write");
    }

    async fn boopie(args: &[&str], env: &[(&str, &str)]) -> Output {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        tokio::task::spawn_blocking(move || {
            let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_boopie"));
            cmd.args(&args).stdin(Stdio::null());
            for key in [
                "BOOPIE_PROXY_URL",
                "BOOPIE_SESSION_FILE",
                "BOOPIE_SESSION",
                "BOOPIE_IDENTITY_FILE",
                "BOOPIE_RELAY_URL",
            ] {
                cmd.env_remove(key);
            }
            for (key, value) in &env {
                cmd.env(key, value);
            }
            cmd.output().expect("run boopie")
        })
        .await
        .expect("join")
    }

    fn json(out: &Output) -> serde_json::Value {
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
            panic!(
                "not JSON: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        })
    }

    #[tokio::test]
    async fn status_services_check_and_exec_against_a_running_proxy() {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream");
        let port = upstream.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });
        let state = temp_dir("e2e-boopie-state");
        let creds = temp_dir("e2e-boopie-creds");
        write_private(&creds.join("up.token"), CREDENTIAL);
        let config = TrustConfig::parse(
            format!(
                r#"{{"vaults":[{{"name":"lab","services":[{{"name":"up","host":"127.0.0.1:{port}","scheme":"http",
                "credential":{{"header":"authorization","prefix":"Bearer ","value_file":"up.token"}},
                "permission":"always",
                "rules":[{{"name":"no-admin","path":"/admin/*","action":"block"}},
                         {{"name":"writes","methods":["POST"],"path":"/*","action":"approval"}}]}}]}}]}}"#
            )
            .as_bytes(),
        )
        .expect("config");
        let console = Console::open(
            config,
            &state,
            &creds,
            OpenOpts::new("https://boopie.example.com", "127.0.0.1:9"),
        )
        .expect("console");
        let id = console
            .create_session("agent", "approver@example.com", "lab", &["up".into()], 1)
            .expect("session");
        let token = console
            .take_reveal(&id, "approver@example.com")
            .expect("token");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy");
        let proxy_url = format!("http://{}", listener.local_addr().expect("proxy addr"));
        let background = Arc::clone(&console);
        tokio::spawn(async move { serve_proxy(background, listener).await });
        let session_dir = temp_dir("e2e-boopie-session");
        let session_file = session_dir.join("session");
        write_private(&session_file, &token);
        let session_path = session_file.to_string_lossy().into_owned();
        let env = [
            ("BOOPIE_PROXY_URL", proxy_url.as_str()),
            ("BOOPIE_SESSION_FILE", session_path.as_str()),
        ];
        let target = |path: &str| format!("http://127.0.0.1:{port}{path}");
        let mut outputs = Vec::new();

        // Piped, so JSON without -o.
        let status = boopie(&["status"], &env).await;
        assert_eq!(status.status.code(), Some(0));
        let report = json(&status);
        assert_eq!(report["state"], "open");
        assert_eq!(report["proxy"], "up");
        assert_eq!(report["session"]["vault"], "lab");
        assert_eq!(report["session"]["id"], id.as_str());
        outputs.push(status);

        let table = boopie(&["status", "-o", "table"], &env).await;
        assert!(String::from_utf8_lossy(&table.stdout).contains("STATE"));
        outputs.push(table);

        let services = boopie(&["services", "-o", "json"], &env).await;
        assert_eq!(services.status.code(), Some(0));
        let list = json(&services);
        assert_eq!(list[0]["name"], "up");
        assert_eq!(list[0]["permission"], "always");
        assert_eq!(list[0]["host"], format!("127.0.0.1:{port}"));
        outputs.push(services);

        let missing = boopie(&["services", "nope"], &env).await;
        assert_eq!(missing.status.code(), Some(3));
        outputs.push(missing);

        let held = boopie(&["check", "POST", &target("/v1/items")], &env).await;
        assert_eq!(held.status.code(), Some(0));
        let report = json(&held);
        assert_eq!(report["outcome"], "approval");
        assert_eq!(report["rule"], "writes");
        assert_eq!(report["step"], 6);
        assert!(console.approvals().is_empty(), "check created an approval");
        outputs.push(held);

        let blocked = boopie(&["check", "get", &target("/admin/root"), "-o", "tsv"], &env).await;
        assert_eq!(blocked.status.code(), Some(5));
        assert!(String::from_utf8_lossy(&blocked.stdout).contains("\tno-admin\t"));
        outputs.push(blocked);

        let allowed = boopie(&["check", "GET", &target("/v1/items")], &env).await;
        assert_eq!(allowed.status.code(), Some(0));
        assert_eq!(json(&allowed)["outcome"], "allow");
        outputs.push(allowed);

        let usage = boopie(&["check", "GET"], &env).await;
        assert_eq!(usage.status.code(), Some(2));
        outputs.push(usage);

        let unset = boopie(&["services"], &[]).await;
        assert_eq!(unset.status.code(), Some(2));
        outputs.push(unset);

        let code = boopie(&["exec", "--", "/bin/sh", "-c", "exit 7"], &env).await;
        assert_eq!(code.status.code(), Some(7));
        let code = boopie(&["run", "--", "/bin/sh", "-c", "exit 9"], &env).await;
        assert_eq!(code.status.code(), Some(9));
        let shaped = boopie(
            &[
                "exec",
                "--",
                "/bin/sh",
                "-c",
                "test -n \"$BOOPIE_SESSION\" && test \"$HTTP_PROXY\" = \"$BOOPIE_PROXY_URL\" && test -z \"$BOOPIE_SESSION_FILE\"",
            ],
            &env,
        )
        .await;
        assert_eq!(shaped.status.code(), Some(0), "{shaped:?}");
        let nested = boopie(
            &[
                "exec",
                "--",
                env!("CARGO_BIN_EXE_boopie"),
                "status",
                "-o",
                "json",
            ],
            &env,
        )
        .await;
        assert_eq!(nested.status.code(), Some(0));
        assert_eq!(json(&nested)["token_source"], "BOOPIE_SESSION");
        outputs.push(nested);
        let secret = boopie(&["exec", "--secret", "API_TOKEN", "--", "true"], &env).await;
        assert_eq!(secret.status.code(), Some(2));
        outputs.push(secret);
        let absent = boopie(&["exec", "--", "/nonexistent/boopie-e2e"], &env).await;
        assert_eq!(absent.status.code(), Some(127));
        outputs.push(absent);
        let no_session = boopie(&["exec", "--", "true"], &[]).await;
        assert_eq!(no_session.status.code(), Some(2));
        outputs.push(no_session);

        console
            .stop_session(&id, "approver@example.com")
            .expect("end");
        let ended = boopie(&["status"], &env).await;
        assert_eq!(ended.status.code(), Some(2));
        assert_eq!(json(&ended)["state"], "ended");
        outputs.push(ended);
        let ended_check = boopie(&["check", "GET", &target("/v1/items")], &env).await;
        assert_eq!(ended_check.status.code(), Some(2));
        outputs.push(ended_check);

        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "a command reached the upstream"
        );
        for out in &outputs {
            for stream in [&out.stdout, &out.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(!text.contains(&token), "the session token was printed");
                assert!(!text.contains(CREDENTIAL), "the credential was printed");
                assert!(!text.contains("up.token"), "the credential file was named");
            }
        }
        let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
        assert!(!audit.contains(&token), "the audit log holds the token");
        assert!(
            !audit.contains(CREDENTIAL),
            "the audit log holds the credential"
        );
    }
}

// ---- sealed credential files: sealed by the real commands, read by the console ----

mod sealing {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};
    use std::sync::{Arc, Mutex};

    use aac_broker::console::{Console, OpenOpts, TrustConfig, serve_proxy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::temp_dir;

    const VALUE: &str = "e2e-sealed-credential-canary";

    fn piped(bin: &str, args: &[&str], creds: Option<&Path>, stdin: &[u8]) -> Output {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("CREDENTIALS_DIRECTORY");
        if let Some(dir) = creds {
            cmd.env("CREDENTIALS_DIRECTORY", dir);
        }
        let mut child = cmd.spawn().expect("spawn");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin)
            .expect("write stdin");
        child.wait_with_output().expect("wait")
    }

    fn ok(out: &Output) -> String {
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout.clone()).expect("utf-8")
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("file");
        file.write_all(bytes).expect("write");
    }

    #[tokio::test]
    async fn sealed_by_the_commands_then_injected_by_the_proxy() {
        let broker = env!("CARGO_BIN_EXE_aac-broker");
        let boopie = env!("CARGO_BIN_EXE_boopie");
        let creds = temp_dir("e2e-sealed-creds");
        let mut outputs = Vec::new();

        let first = piped(broker, &["seal-key"], None, b"");
        let first_key = ok(&first);
        let first_pub = String::from_utf8_lossy(&first.stderr).trim().to_owned();
        let sealed = piped(
            boopie,
            &["seal", "--to", &first_pub, "up.token"],
            None,
            format!("{VALUE}\n").as_bytes(),
        );
        let sealed_text = ok(&sealed);
        write_private(&creds.join("seal_key"), first_key.as_bytes());

        // Move it to a second key, as a key rotation does.
        let second = piped(boopie, &["seal-key"], None, b"");
        let second_key = ok(&second);
        let second_pub = String::from_utf8_lossy(&second.stderr).trim().to_owned();
        let derived = piped(broker, &["seal-pub"], None, second_key.as_bytes());
        assert_eq!(ok(&derived).trim(), second_pub);
        let moved = piped(
            broker,
            &["reseal", "--to", &second_pub, "up.token"],
            Some(&creds),
            sealed_text.as_bytes(),
        );
        let moved_text = ok(&moved);
        write_private(&creds.join("seal_key"), second_key.as_bytes());
        write_private(&creds.join("up.token.sealed"), moved_text.as_bytes());
        outputs.extend([first, sealed, second, derived, moved]);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream");
        let port = upstream.local_addr().expect("addr").port();
        let record = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                record.lock().expect("seen").extend_from_slice(&buf[..n]);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });
        let config = TrustConfig::parse(
            format!(
                r#"{{"vaults":[{{"name":"lab","services":[{{"name":"up","host":"127.0.0.1:{port}","scheme":"http",
                "credential":{{"header":"authorization","prefix":"Bearer ","value_file":"up.token"}},
                "permission":"always"}}]}}]}}"#
            )
            .as_bytes(),
        )
        .expect("config");
        let state = temp_dir("e2e-sealed-state");
        let console = Console::open(
            config,
            &state,
            &creds,
            OpenOpts::new("https://boopie.example.com", "127.0.0.1:9"),
        )
        .expect("console opens the sealed file");
        let id = console
            .create_session("agent", "approver@example.com", "lab", &["up".into()], 1)
            .expect("session");
        let token = console
            .take_reveal(&id, "approver@example.com")
            .expect("token");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy");
        let proxy = listener.local_addr().expect("proxy addr");
        tokio::spawn(async move { serve_proxy(console, listener).await });

        let mut sock = tokio::net::TcpStream::connect(proxy)
            .await
            .expect("connect");
        sock.write_all(
            format!(
                "GET http://127.0.0.1:{port}/v1/items HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("request");
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.expect("response");
        let resp = String::from_utf8_lossy(&resp);
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        let upstream_saw = String::from_utf8(seen.lock().expect("seen").clone()).expect("utf-8");
        assert!(
            upstream_saw
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {VALUE}").to_ascii_lowercase()),
            "{upstream_saw}"
        );
        assert!(!upstream_saw.contains("boopie-sealed"), "{upstream_saw}");

        let key_hex = |key: &str| key.trim().rsplit_once(':').expect("key").1.to_owned();
        let secrets = [VALUE.to_owned(), key_hex(&first_key), key_hex(&second_key)];
        for out in &outputs {
            for secret in &secrets {
                assert!(
                    !String::from_utf8_lossy(&out.stderr).contains(secret.as_str()),
                    "a secret reached stderr"
                );
            }
            assert!(
                !String::from_utf8_lossy(&out.stdout).contains(VALUE),
                "the value reached stdout"
            );
        }
        let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
        for secret in &secrets {
            assert!(
                !audit.contains(secret.as_str()),
                "a secret reached the audit log"
            );
        }
        assert!(!resp.contains(VALUE), "the value reached the agent");
    }
}

// ---- SSH keys: the agent socket and git commit signing, with the real commands ----

mod ssh_signing {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::process::{Command, Output, Stdio};
    use std::sync::Arc;

    use aac_broker::console::{Console, OpenOpts, Picked, TrustConfig, serve_proxy};
    use aac_broker::ssh::PrivateKey;

    use super::temp_dir;

    /// Stands in for a token someone left in a remote URL.
    const CANARY: &str = "e2e-remote-token-canary";
    const BOOPIE: &str = env!("CARGO_BIN_EXE_boopie");

    fn write_private(path: &Path, bytes: &[u8]) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("file");
        file.write_all(bytes).expect("write");
    }

    fn have(tool: &str) -> bool {
        Command::new(tool)
            .arg("-?")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    struct Agent {
        env: Vec<(String, String)>,
        token: String,
        key_text: String,
        seed: [u8; 32],
        state: std::path::PathBuf,
        console: Arc<Console>,
    }

    impl Agent {
        fn command(&self, program: &str) -> Command {
            let mut cmd = Command::new(program);
            for key in [
                "BOOPIE_PROXY_URL",
                "BOOPIE_SESSION_FILE",
                "BOOPIE_SESSION",
                "BOOPIE_GIT_REPO",
                "SSH_AUTH_SOCK",
                "GIT_CONFIG_GLOBAL",
                "GIT_CONFIG_SYSTEM",
            ] {
                cmd.env_remove(key);
            }
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .stdin(Stdio::null());
            for (key, value) in &self.env {
                cmd.env(key, value);
            }
            cmd
        }

        async fn run(&self, program: &str, args: &[&str], dir: Option<&Path>) -> Output {
            let mut cmd = self.command(program);
            cmd.args(args);
            if let Some(dir) = dir {
                cmd.current_dir(dir);
            }
            tokio::task::spawn_blocking(move || cmd.output().expect("run"))
                .await
                .expect("join")
        }
    }

    /// The login that the real-sshd test makes: the user this test runs as.
    fn local_user() -> String {
        Command::new("id")
            .arg("-un")
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .map(|name| name.trim().to_string())
            .unwrap_or_default()
    }

    async fn start() -> Agent {
        start_with_seed([31; 32]).await
    }

    async fn start_with_seed(seed: [u8; 32]) -> Agent {
        let key = PrivateKey::from_seed(&seed);
        let user = local_user();
        let state = temp_dir("e2e-ssh-state");
        let creds = temp_dir("e2e-ssh-creds");
        let key_text = key.to_openssh("").to_string();
        write_private(&creds.join("deploy.key"), key_text.as_bytes());
        let host = PrivateKey::from_seed(&[32; 32]);
        let config = TrustConfig::parse(
            format!(
                r#"{{"vaults":[{{"name":"lab","ssh_keys":[{{"name":"deploy","value_file":"deploy.key",
                "public_key":"{}",
                "hosts":[{{"name":"build","host_key":"{}","users":["{user}"],"permission":"always"}},
                         {{"name":"local","host_key":"{}","users":["{user}"],"permission":"always"}}],
                "repos":[{{"repo":"example.com/team/*","permission":"always"}}]}}]}}]}}"#,
                key.public().line(""),
                host.public().line(""),
                PrivateKey::from_seed(&[33; 32]).public().line(""),
            )
            .as_bytes(),
        )
        .expect("config");
        let console = Console::open(
            config,
            &state,
            &creds,
            OpenOpts::new("https://boopie.example.com", "127.0.0.1:9"),
        )
        .expect("console");
        let picked = Picked {
            services: Vec::new(),
            ssh_keys: vec!["deploy".into()],
        };
        let id = console
            .create_session_with("agent", "approver@example.com", "lab", &picked, 1)
            .expect("session");
        let token = console
            .take_reveal(&id, "approver@example.com")
            .expect("token");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy");
        let proxy_url = format!("http://{}", listener.local_addr().expect("proxy addr"));
        let background = Arc::clone(&console);
        tokio::spawn(async move { serve_proxy(background, listener).await });
        let session_file = temp_dir("e2e-ssh-session").join("session");
        write_private(&session_file, format!("{token}\n").as_bytes());
        Agent {
            env: vec![
                ("BOOPIE_PROXY_URL".into(), proxy_url),
                (
                    "BOOPIE_SESSION_FILE".into(),
                    session_file.to_string_lossy().into_owned(),
                ),
            ],
            token,
            key_text,
            seed,
            state,
            console,
        }
    }

    fn assert_clean(agent: &Agent, outputs: &[Output]) {
        use base64::Engine;
        let mut secrets = vec![
            agent.token.clone(),
            CANARY.to_string(),
            hex::encode(agent.seed),
            base64::engine::general_purpose::STANDARD.encode(agent.seed),
        ];
        secrets.extend(
            agent
                .key_text
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .map(str::to_string),
        );
        let audit = std::fs::read_to_string(agent.state.join("audit.log")).expect("audit");
        let sessions =
            std::fs::read_to_string(agent.state.join("sessions.json")).expect("sessions");
        for secret in &secrets {
            assert!(
                !sessions.contains(secret.as_str()),
                "sessions contain a secret"
            );
            assert!(
                !audit.contains(secret.as_str()),
                "the audit log holds a secret"
            );
            for out in outputs {
                for stream in [&out.stdout, &out.stderr] {
                    assert!(
                        !String::from_utf8_lossy(stream).contains(secret.as_str()),
                        "a command printed a secret"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn ssh_keys_lists_what_the_session_may_sign() {
        let agent = start().await;
        let public = PrivateKey::from_seed(&[31; 32]).public();
        let listed = agent.run(BOOPIE, &["ssh-keys", "-o", "json"], None).await;
        assert_eq!(listed.status.code(), Some(0), "{listed:?}");
        let keys: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("json");
        assert_eq!(keys[0]["name"], "deploy");
        assert_eq!(keys[0]["fingerprint"], public.fingerprint());
        assert_eq!(keys[0]["hosts"][0]["name"], "build");
        assert_eq!(keys[0]["repos"][0]["repo"], "example.com/team/*");
        let table = agent.run(BOOPIE, &["ssh-keys", "-o", "table"], None).await;
        let text = String::from_utf8_lossy(&table.stdout).into_owned();
        assert!(text.contains("FINGERPRINT"), "{text}");
        assert!(text.contains("login"), "{text}");
        assert!(text.contains("git"), "{text}");
        assert_clean(&agent, &[listed, table]);
    }

    // The socket server is read from with blocking calls while the
    // console answers on another worker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_socket_offers_the_session_keys() {
        let agent = start().await;
        if !have("ssh-add") {
            eprintln!("skipped: ssh-add is not installed");
            return;
        }
        let line = PrivateKey::from_seed(&[31; 32]).public().line("deploy");
        let mut outputs = Vec::new();

        // Wrapped: the command gets SSH_AUTH_SOCK and its exit status passes through.
        let wrapped = agent
            .run(BOOPIE, &["ssh-agent", "--", "ssh-add", "-L"], None)
            .await;
        assert_eq!(wrapped.status.code(), Some(0), "{wrapped:?}");
        assert_eq!(String::from_utf8_lossy(&wrapped.stdout).trim(), line);
        let code = agent
            .run(
                BOOPIE,
                &[
                    "ssh-agent",
                    "--",
                    "/bin/sh",
                    "-c",
                    "test -S \"$SSH_AUTH_SOCK\" && exit 7",
                ],
                None,
            )
            .await;
        assert_eq!(code.status.code(), Some(7), "{code:?}");
        outputs.push(wrapped);

        // A socket path, served until the process ends.
        let socket = temp_dir("e2e-ssh-socket").join("agent.sock");
        let socket_text = socket.to_string_lossy().into_owned();
        let mut serving = agent.command(BOOPIE);
        serving
            .args(["ssh-agent", "--socket", &socket_text])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = serving.spawn().expect("ssh-agent");
        let mut first = String::new();
        BufReader::new(child.stderr.take().expect("stderr"))
            .read_line(&mut first)
            .expect("listening line");
        assert!(first.contains("listening on"), "{first}");
        let mode = std::fs::metadata(&socket).expect("socket").permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );
        let mut list = agent.command("ssh-add");
        list.arg("-L").env("SSH_AUTH_SOCK", &socket);
        let listed = tokio::task::spawn_blocking(move || list.output().expect("ssh-add"))
            .await
            .expect("join");
        assert_eq!(String::from_utf8_lossy(&listed.stdout).trim(), line);
        // The agent holds no key to add or remove.
        let mut add = agent.command("ssh-add");
        add.arg("-D").env("SSH_AUTH_SOCK", &socket);
        let refused = tokio::task::spawn_blocking(move || add.output().expect("ssh-add"))
            .await
            .expect("join");
        assert!(!refused.status.success());
        let _ = child.kill();
        let _ = child.wait();
        outputs.push(listed);
        outputs.push(refused);
        assert_clean(&agent, &outputs);
    }

    fn git(agent: &Agent, dir: &Path, args: &[&str]) -> Command {
        let mut cmd = agent.command("git");
        cmd.arg("-C").arg(dir).args(args);
        cmd
    }

    async fn output(mut cmd: Command) -> Output {
        tokio::task::spawn_blocking(move || cmd.output().expect("git"))
            .await
            .expect("join")
    }

    #[tokio::test]
    async fn git_signs_commits_through_boopie_only_for_listed_repos() {
        if !have("git") || !have("ssh-keygen") {
            eprintln!("skipped: git or ssh-keygen is not installed");
            return;
        }
        let agent = start().await;
        let public = PrivateKey::from_seed(&[31; 32]).public();
        let repo = temp_dir("e2e-ssh-repo");
        let signers = repo.join("allowed_signers");
        std::fs::write(&signers, format!("agent@example.com {}\n", public.line("")))
            .expect("signers");
        let signers_text = signers.to_string_lossy().into_owned();
        let signing_key = format!("key::{}", public.line(""));
        let remote = format!("https://x-access-token:{CANARY}@example.com/team/project.git");
        let mut outputs = Vec::new();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", "Agent"],
            vec!["config", "user.email", "agent@example.com"],
            vec!["config", "gpg.format", "ssh"],
            vec!["config", "gpg.ssh.program", BOOPIE],
            vec!["config", "user.signingkey", &signing_key],
            vec!["config", "gpg.ssh.allowedSignersFile", &signers_text],
            vec!["remote", "add", "origin", &remote],
        ] {
            let out = output(git(&agent, &repo, &args)).await;
            assert!(out.status.success(), "{args:?}: {out:?}");
        }

        let signed = output(git(
            &agent,
            &repo,
            &["commit", "-q", "-S", "--allow-empty", "-m", "Fix the build"],
        ))
        .await;
        assert!(signed.status.success(), "{signed:?}");
        let verified = output(git(&agent, &repo, &["verify-commit", "HEAD"])).await;
        assert!(verified.status.success(), "{verified:?}");
        let audit = std::fs::read_to_string(agent.state.join("audit.log")).expect("audit");
        assert!(
            audit.contains("\"repo\":\"example.com/team/project\""),
            "{audit}"
        );
        outputs.push(signed);
        outputs.push(verified);

        // Another repository is refused, and nothing is committed.
        let elsewhere = "https://example.com/other/project.git";
        let out = output(git(
            &agent,
            &repo,
            &["remote", "set-url", "origin", elsewhere],
        ))
        .await;
        assert!(out.status.success());
        let refused = output(git(
            &agent,
            &repo,
            &["commit", "-q", "-S", "--allow-empty", "-m", "Not here"],
        ))
        .await;
        assert!(!refused.status.success(), "{refused:?}");
        let stderr = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(
            stderr.contains("does not sign for example.com/other/project"),
            "{stderr}"
        );
        outputs.push(refused);

        // Git maps signing failures to its own code. Check the signer directly too.
        std::fs::write(repo.join("key.pub"), public.line("")).expect("public key");
        let sign = ["-Y", "sign", "-n", "git", "-f", "key.pub", "-"];
        let denied = agent.run(BOOPIE, &sign, Some(&repo)).await;
        assert_eq!(denied.status.code(), Some(5));
        assert!(denied.stdout.is_empty());
        outputs.push(denied);

        // BOOPIE_GIT_REPO names the repository when the remote does not.
        let mut named = git(
            &agent,
            &repo,
            &["commit", "-q", "-S", "--allow-empty", "-m", "Named"],
        );
        named.env("BOOPIE_GIT_REPO", "example.com/team/named");
        let named = output(named).await;
        assert!(named.status.success(), "{named:?}");
        outputs.push(named);

        // Once the session ends, nothing is signed.
        let (open, _) = agent.console.sessions();
        agent
            .console
            .stop_session(&open[0].id, "approver@example.com")
            .expect("end");
        let ended = output(git(
            &agent,
            &repo,
            &["commit", "-q", "-S", "--allow-empty", "-m", "Too late"],
        ))
        .await;
        assert!(!ended.status.success(), "{ended:?}");
        outputs.push(ended);
        let ended = agent.run(BOOPIE, &sign, Some(&repo)).await;
        assert_eq!(ended.status.code(), Some(2));
        assert!(ended.stdout.is_empty());
        assert!(String::from_utf8_lossy(&ended.stderr).contains("the session is ended"));
        outputs.push(ended);
        let log = output(git(&agent, &repo, &["log", "--format=%s"])).await;
        assert_eq!(
            String::from_utf8_lossy(&log.stdout),
            "Named\nFix the build\n"
        );
        assert_clean(&agent, &outputs);
    }

    /// A real sshd on a loopback port, and a real ssh client signing in
    /// through `boopie ssh-agent`. sshd wants its privilege separation
    /// directory and a free port, so this runs only when asked:
    /// `BOOPIE_TEST_SSHD=1 cargo test --test e2e`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_ssh_login_is_signed_for_a_listed_host_only() {
        let sshd = "/usr/sbin/sshd";
        if std::env::var("BOOPIE_TEST_SSHD").as_deref() != Ok("1")
            || !Path::new(sshd).exists()
            || !have("ssh")
        {
            eprintln!("skipped: set BOOPIE_TEST_SSHD=1 with sshd and ssh installed");
            return;
        }
        // Never authorize a predictable test key on a listening daemon.
        let agent = start_with_seed(rand::random()).await;
        let local = PrivateKey::from_seed(&rand::random());
        let identity = temp_dir("e2e-ssh-local").join("key");
        write_private(&identity, local.to_openssh("").as_bytes());
        let user = local_user();
        let authorized = PrivateKey::from_seed(&agent.seed).public().line("");
        let (mut listed, listed_port, listed_known) = spawn_sshd(sshd, 33, &authorized).await;
        let (mut jump, jump_port, jump_known) = spawn_sshd(sshd, 32, &authorized).await;
        let (mut unlisted, unlisted_port, unlisted_known) = spawn_sshd(
            sshd,
            34,
            &format!("{authorized}\n{}", local.public().line("")),
        )
        .await;
        let login = |port: u16, known: &Path, onward: bool| {
            let independent = onward && port == unlisted_port;
            let port = port.to_string();
            let known = format!("UserKnownHostsFile={}", known.display());
            let target = format!("{user}@127.0.0.1");
            let mut cmd = agent.command(BOOPIE);
            cmd.args(["ssh-agent", "--", "ssh"]);
            if independent {
                // Authenticate with only the throwaway key, keeping the
                // agent available for forwarding (IdentityAgent=none does not).
                cmd.args(["-o", "IdentitiesOnly=yes", "-i"]).arg(&identity);
            } else {
                cmd.args(["-o", "IdentityFile=none"]);
            }
            if onward {
                cmd.arg("-A");
            }
            cmd.args([
                "-F",
                "/dev/null",
                "-p",
                &port,
                "-o",
                &known,
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "HostKeyAlgorithms=ssh-ed25519",
                &target,
            ]);
            if onward {
                let known = listed_known.to_string_lossy().replace('\'', "'\\''");
                cmd.arg(format!(
                    "ssh -F /dev/null -p {listed_port} -o 'UserKnownHostsFile={known}' \
                    -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentityFile=none \
                    -o HostKeyAlgorithms=ssh-ed25519 127.0.0.1 echo signed-in"
                ));
            } else {
                cmd.args(["echo", "signed-in"]);
            }
            cmd
        };
        let signed = output(login(listed_port, &listed_known, false)).await;
        let refused = output(login(unlisted_port, &unlisted_known, false)).await;
        let forwarded = output(login(jump_port, &jump_known, true)).await;
        let blocked = output(login(unlisted_port, &unlisted_known, true)).await;
        for daemon in [&mut listed, &mut unlisted, &mut jump] {
            let _ = daemon.kill();
            let _ = daemon.wait();
        }
        assert!(signed.status.success(), "{signed:?}");
        assert_eq!(String::from_utf8_lossy(&signed.stdout).trim(), "signed-in");
        assert!(!refused.status.success(), "{refused:?}");
        assert!(forwarded.status.success(), "{forwarded:?}");
        assert_eq!(forwarded.stdout, b"signed-in\n");
        assert!(!blocked.status.success(), "{blocked:?}");
        let audit = std::fs::read_to_string(agent.state.join("audit.log")).expect("audit");
        assert!(
            audit.lines().any(|line| line.contains("ssh_sign")
                && line.contains("\"via\":[\"build\"]")
                && line.contains("\"ssh_host\":\"local\"")),
            "{audit}"
        );
        assert!(
            audit.contains("\"reason\":\"hop_not_allowed\""),
            "{blocked:?}: {audit}"
        );
        assert!(audit.contains("\"event\":\"ssh_sign\""), "{audit}");
        assert!(audit.contains("\"ssh_host\":\"local\""), "{audit}");
        assert!(audit.contains("\"reason\":\"host_not_allowed\""), "{audit}");
        assert_clean(&agent, &[signed, refused, forwarded, blocked]);
    }

    /// sshd on a free loopback port with the host key from `seed`, and a
    /// known_hosts file that names it.
    async fn spawn_sshd(
        sshd: &str,
        seed: u8,
        authorized: &str,
    ) -> (std::process::Child, u16, std::path::PathBuf) {
        let dir = temp_dir("e2e-sshd");
        let host = PrivateKey::from_seed(&[seed; 32]);
        write_private(&dir.join("host_key"), host.to_openssh("").as_bytes());
        std::fs::write(dir.join("authorized_keys"), format!("{authorized}\n")).expect("keys");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
        std::fs::write(
            dir.join("sshd_config"),
            format!(
                "ListenAddress 127.0.0.1:{port}\nHostKey {}\nAuthorizedKeysFile {}\nPidFile {}\n\
StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
PubkeyAuthentication yes\nPermitRootLogin prohibit-password\n",
                path("host_key"),
                path("authorized_keys"),
                path("sshd.pid")
            ),
        )
        .expect("sshd config");
        let known = dir.join("known_hosts");
        std::fs::write(
            &known,
            format!("[127.0.0.1]:{port} {}\n", host.public().line("")),
        )
        .expect("known hosts");
        let daemon = Command::new(sshd)
            .args(["-D", "-e", "-f", &path("sshd_config")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sshd");
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        (daemon, port, known)
    }
}
