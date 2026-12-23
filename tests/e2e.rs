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

#[test]
fn broker_metrics_bind_is_audited_but_bearers_never_reach_logs() {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::{Command, Stdio};

    let state = temp_dir("metrics-state");
    let creds = temp_dir("metrics-creds");
    let token = util::random_hex(32);
    let wrong = util::random_hex(32);
    let secret = util::random_hex(32);
    let hook = util::random_hex(32);
    for (name, value) in [
        (
            "webhook.json",
            format!(r#"{{"url":"https://example.com/{hook}"}}"#),
        ),
        ("metrics_token", token.clone()),
        ("ntfy_token", util::random_hex(32)),
        (
            "identity",
            secrets::encode_identity(&IdentityKeyPair::generate()).to_string(),
        ),
        (
            "psks.json",
            format!(r#"{{"test":"{}"}}"#, Psk::generate().to_hex()),
        ),
        (
            "items.json",
            format!(r#"{{"{ITEM}":{{"label":"test item","fields":{{"password":"{secret}"}}}}}}"#),
        ),
    ] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(creds.join(name))
            .expect("credential")
            .write_all(value.as_bytes())
            .expect("write");
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_aac-broker"))
        .env_clear()
        .env("CREDENTIALS_DIRECTORY", &creds)
        .env("STATE_DIRECTORY", &state)
        .env("AAC_BROKER_SOCKET", state.join("web.sock"))
        .env("AAC_BROKER_ORIGIN", ORIGIN)
        .env("AAC_BROKER_RELAY_URL", "wss://127.0.0.1:0")
        .env("AAC_BROKER_NOTIFIERS", "ntfy,webhook")
        .env("AAC_BROKER_NTFY_URL", ORIGIN)
        .env("AAC_BROKER_NTFY_TOPIC", "approvals")
        .env("AAC_BROKER_METRICS_BIND", "127.0.0.1:0")
        .stderr(Stdio::piped())
        .spawn()
        .expect("start broker");
    // Discover the ephemeral port from the start record. Reap the child
    // before making assertions, including on startup or socket failure.
    let log = state.join(aac_broker::audit::AUDIT_FILE);
    let address = (0..500).find_map(|_| {
        std::thread::sleep(Duration::from_millis(10));
        let text = std::fs::read_to_string(&log).ok()?;
        // The first record starts the audit chain; find the start entry.
        let start = text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|record| record["event"] == "start")?;
        start["metrics"].as_str()?.parse::<SocketAddr>().ok()
    });
    let scrape = |bearer: &str| -> std::io::Result<String> {
        let addr = address.ok_or_else(|| std::io::Error::other("no metrics address"))?;
        let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;
        write!(
            sock,
            "GET /metrics HTTP/1.1\r\nAuthorization: Bearer {bearer}\r\n\r\n"
        )?;
        let mut out = String::new();
        sock.read_to_string(&mut out)?;
        Ok(out)
    };
    let denied = scrape(&wrong);
    let ok = scrape(&token);
    let _ = child.kill();
    let output = child.wait_with_output().expect("reap broker");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let audit = std::fs::read_to_string(log).expect("audit");
    let denied = denied.expect("denied scrape");
    let ok = ok.expect("scrape");
    assert!(denied.starts_with("HTTP/1.1 401 "));
    assert!(ok.starts_with("HTTP/1.1 200 ") && ok.contains("aac_broker_relay_up 0\n"));
    assert!(stderr.contains(&address.expect("address").to_string()));
    assert!(stderr.contains("notifiers ntfy, webhook"));
    for surface in [&*stderr, &audit, &denied, &ok] {
        for value in [&token, &wrong, &secret, &hook] {
            assert!(!surface.contains(value));
        }
    }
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

// ---- boopie run and boopie secrets: the real client, over the relay ----

mod secret_release {
    use std::collections::HashMap;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::{Arc, Mutex};

    use aac_broker::broker::Broker;
    use aac_broker::bws::SecretSource;
    use aac_broker::config::Settings;
    use aac_broker::identities::{Bundle, Identity, IdentityGrant, credential_hash};
    use aac_broker::permission::Permission;
    use aac_broker::push::{Notifier, Recorder};
    use aac_broker::run::{self, RelayError};
    use aac_broker::secret_grant::SecretService;
    use aac_broker::secret_protocol::{Mapping, Release};
    use aac_broker::{relay, secrets, util, web};
    use aac_broker_server::server::body::RequestBody;
    use ap_client::Psk;
    use ap_proxy_protocol::IdentityKeyPair;
    use bytes::Bytes;
    use http::{Request, StatusCode, header};
    use http_body_util::{BodyExt, Empty, Full};
    use tower::ServiceExt;
    use zeroize::Zeroizing;

    use super::{EMAIL, Hub, ITEM, ORIGIN, temp_dir, wait_for};

    struct Store {
        values: HashMap<&'static str, &'static str>,
        calls: Mutex<Vec<String>>,
        audit_path: std::path::PathBuf,
    }

    impl SecretSource for Store {
        fn fetch<'a>(
            &'a self,
            name: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>,
        > {
            self.calls.lock().expect("calls").push(name.to_owned());
            if name == "AUDIT_FAILURE" {
                // After approval but before returning a valid value: the real
                // audit writer must refuse a file with multiple links.
                std::fs::hard_link(&self.audit_path, self.audit_path.with_extension("blocked"))
                    .expect("block audit appends");
            }
            let got = self
                .values
                .get(name)
                .map(|v| Zeroizing::new((*v).to_owned()))
                .ok_or_else(|| format!("store-error-canary: {NPM_VALUE}"));
            Box::pin(async move { got })
        }
    }

    const NPM_VALUE: &str = "e2e-npm-value-canary";
    const DEPLOY_VALUE: &str = "e2e-deploy-value-canary";

    /// The approval page, as the approver's browser sees it. A body makes
    /// it a same-origin form post.
    async fn page(
        broker: &Arc<Broker>,
        actor: &str,
        uri: &str,
        form: Option<String>,
    ) -> (StatusCode, String) {
        let req = Request::builder()
            .uri(uri)
            .header(web::APPROVER_HEADER, actor);
        let req = match form {
            Some(form) => req
                .method("POST")
                .header(header::ORIGIN, ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(RequestBody::new(Full::new(Bytes::from(form)))),
            None => req.body(RequestBody::new(Empty::<Bytes>::new())),
        }
        .expect("request");
        let resp = web::router(Arc::clone(broker))
            .oneshot(req)
            .await
            .expect("infallible");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn vote_form<'a>(html: &'a str, action: &str) -> &'a str {
        let at = html
            .find(&format!("action=\"{action}\""))
            .expect("approve form");
        let rest = &html[at..];
        let v = rest.find("name=\"csrf\" value=\"").expect("token") + 19;
        &rest[v..v + rest[v..].find('"').expect("quote")]
    }

    // Run the real broker/client exchange with captured logs. The approved
    // output is deliberately directed to a private buffer, not the test log.
    #[tokio::test]
    async fn secret_relay_logs_are_value_and_token_free() {
        if let Ok(token) = std::env::var("TEST_PAIRING_CANARY") {
            for two_person in [false, true] {
                secret_relay_exchange(Psk::from_hex(&token).expect("psk"), two_person).await;
            }
            return;
        }
        let token = Psk::generate().to_hex();
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "secret_release::secret_relay_logs_are_value_and_token_free",
                "--nocapture",
            ])
            .env("TEST_PAIRING_CANARY", &token)
            .output()
            .expect("run exchange");
        for stream in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(stream);
            for marker in [
                NPM_VALUE,
                DEPLOY_VALUE,
                &token,
                &credential_hash(&token),
                "store-error-canary",
            ] {
                assert!(!text.contains(marker), "secret in relay logs");
            }
        }
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    }

    async fn secret_relay_exchange(ci: Psk, two_person: bool) {
        let dir = temp_dir("e2e-secrets");
        let item = secrets::parse_items(
            format!(r#"{{"{ITEM}": {{"label": "example item (e2e)", "fields": {{"password": "unused"}}}}}}"#)
                .as_bytes(),
        )
        .expect("items");
        let mac = Psk::generate();
        let psks = secrets::parse_psks(
            format!(r#"{{"mac": "{}", "ci": "{}"}}"#, mac.to_hex(), ci.to_hex()).as_bytes(),
        )
        .expect("psks");
        let key = IdentityKeyPair::generate();
        let broker_fp = key.identity().fingerprint();
        let push = Arc::new(Recorder::default());
        let broker = Broker::new(
            Settings::new(ORIGIN),
            item,
            vec!["mac".into(), "ci".into()],
            &broker_fp,
            &dir,
            Arc::clone(&push) as Arc<dyn Notifier>,
        )
        .expect("broker");
        broker.set_identity_names(["ci".into()]);
        let grant = |secret: &str, permission| IdentityGrant {
            scope: None,
            two_person: two_person && secret == "DEPLOY_KEY",
            step_up: false,
            secret: secret.into(),
            permission,
            readable: secret != "DEPLOY_KEY",
            canary: None,
        };
        let identity = Identity {
            name: "ci".into(),
            hash: credential_hash(&ci.to_hex()),
            grants: vec![
                grant("NPM_TOKEN", Permission::Always),
                grant("DEPLOY_KEY", Permission::Approval),
                grant("OLD_KEY", Permission::Never),
                grant("UNAVAILABLE", Permission::Approval),
                grant("AUDIT_FAILURE", Permission::Approval),
                IdentityGrant {
                    canary: Some(aac_broker::canary::Canary::Alert),
                    ..grant("ARCHIVE_KEY", Permission::Always)
                },
            ],
            bundles: vec![Bundle {
                name: "deploy".into(),
                secrets: vec![
                    Mapping {
                        env: "NPM_CONFIG_TOKEN".into(),
                        secret: "NPM_TOKEN".into(),
                    },
                    Mapping::same("DEPLOY_KEY"),
                ],
                permission: None,
            }],
        };
        let store = Arc::new(Store {
            values: HashMap::from([
                ("NPM_TOKEN", NPM_VALUE),
                ("DEPLOY_KEY", DEPLOY_VALUE),
                ("OLD_KEY", "e2e-never-released"),
                ("AUDIT_FAILURE", DEPLOY_VALUE),
            ]),
            calls: Mutex::new(Vec::new()),
            audit_path: dir.join("audit.log"),
        });
        let svc = SecretService::open(
            &dir,
            vec![identity],
            Arc::clone(&store) as Arc<dyn SecretSource>,
            Arc::clone(&push) as Arc<dyn Notifier>,
            ORIGIN,
            broker.audit_log(),
            Some(broker.canary_response(None)),
        )
        .expect("secret service");
        svc.set_release_gate(broker.release_gate());
        broker.set_secret_service(Arc::clone(&svc));
        let hub = Hub::default();
        let factory: relay::ProxyFactory = {
            let hub = hub.clone();
            Box::new(move || Box::new(hub.client()))
        };
        tokio::spawn(relay::run(Arc::clone(&broker), key, psks, factory));
        let b = Arc::clone(&broker);
        wait_for("relay", move || b.relay_up()).await;

        let token_path = dir.join("identity-token");
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&token_path)
                .expect("token file");
            writeln!(file, "{}_{}", ci.to_hex(), util::fp_hex(&broker_fp)).expect("write");
        }
        let pairing = run::read_pairing(&token_path).expect("pairing");

        // boopie secrets: names and permissions, no value, nothing fetched.
        let listing = run::list_secrets(Box::new(hub.client()), &pairing)
            .await
            .expect("listing");
        let names: Vec<_> = listing
            .secrets
            .iter()
            .map(|s| (s.name.as_str(), s.permission))
            .collect();
        assert_eq!(
            names,
            [
                ("NPM_TOKEN", Permission::Always),
                ("DEPLOY_KEY", Permission::Approval),
                ("UNAVAILABLE", Permission::Approval),
                ("AUDIT_FAILURE", Permission::Approval),
                ("ARCHIVE_KEY", Permission::Always)
            ]
        );
        assert_eq!(listing.bundles.len(), 1);
        assert_eq!(listing.bundles[0].name, "deploy");
        assert_eq!(listing.bundles[0].permission, Permission::Approval);
        assert!(store.calls.lock().expect("calls").is_empty());

        // --secret VAR=NAME: always, so released at once, as VAR.
        let tool = ["tool".into()];
        let cmd = run::command_line_digest(&tool).expect("digest");
        let mapped = Release::Secrets(vec![Mapping {
            env: "NPM_CONFIG_TOKEN".into(),
            secret: "NPM_TOKEN".into(),
        }]);
        let values = run::fetch_secrets(Box::new(hub.client()), &pairing, &mapped, &cmd, &tool)
            .await
            .expect("mapped");
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, "NPM_CONFIG_TOKEN");
        assert_eq!(values[0].1.as_str(), NPM_VALUE);

        // A never grant is refused as a denial, and nothing is fetched.
        let calls = store.calls.lock().expect("calls").len();
        let never = Release::Secrets(vec![Mapping::same("OLD_KEY")]);
        let refused =
            run::fetch_secrets(Box::new(hub.client()), &pairing, &never, &cmd, &tool).await;
        assert_eq!(refused.err(), Some(RelayError::Denied));
        assert_eq!(store.calls.lock().expect("calls").len(), calls);

        // A decoy denies the entire set before even the ordinary member is fetched.
        push.take();
        let decoy = Release::Secrets(vec![
            Mapping::same("NPM_TOKEN"),
            Mapping::same("ARCHIVE_KEY"),
        ]);
        let private = ["private-command-sentinel".into()];
        let digest = run::command_line_digest(&private).expect("digest");
        let error = run::fetch_secrets(Box::new(hub.client()), &pairing, &decoy, &digest, &private)
            .await
            .err();
        assert_eq!(error, Some(RelayError::Denied));
        assert_eq!(store.calls.lock().expect("calls").len(), calls);
        assert!(svc.list_pending().is_empty());
        let alerts = push.take();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].priority, aac_broker::push::Priority::High);
        assert!(alerts[0].click.is_none());
        let (_, index) = page(&broker, EMAIL, "/", None).await;
        let log = std::fs::read_to_string(dir.join("audit.log")).expect("audit");
        let shown = format!("{alerts:?}{error:?}{index}{log}");
        for value in [
            NPM_VALUE,
            DEPLOY_VALUE,
            &ci.to_hex(),
            "private-command-sentinel",
            &digest,
        ] {
            assert!(!shown.contains(value), "private request data escaped");
        }

        // An ordinary run grant, a never grant and an absent grant are not
        // stdout permissions. No output, push, or fetch on these paths.
        push.take();
        for name in ["DEPLOY_KEY", "OLD_KEY", "UNKNOWN"] {
            let mut output = Vec::new();
            let result =
                run::read_secret(Box::new(hub.client()), &pairing, name, &mut output).await;
            assert_eq!(result, Err(RelayError::Denied));
            assert!(output.is_empty());
        }
        assert!(push.take().is_empty());
        assert_eq!(store.calls.lock().expect("calls").len(), calls);

        // Even the always grant needs a new approval each time.
        let mut seen = Vec::new();
        let token = ci.to_hex();
        let clean_state = |text: &str| {
            for marker in [NPM_VALUE, DEPLOY_VALUE, &token, "store-error-canary"] {
                assert!(!text.contains(marker), "secret outside stdout");
            }
        };
        // Private grants bind to the credential hash. Public surfaces must not.
        let hash = credential_hash(&token);
        let clean = |text: &str| {
            clean_state(text);
            assert!(!text.contains(&hash), "credential hash exposed");
        };
        let reads = [
            ("NPM_TOKEN", "approve", true),
            ("NPM_TOKEN", "deny", false),
            ("NPM_TOKEN", "approve", true),
            ("UNAVAILABLE", "approve", false),
            ("AUDIT_FAILURE", "approve", false),
        ];
        for (name, action, released) in reads {
            let before = store.calls.lock().expect("calls").len();
            let mut output = Vec::new();
            let read = run::read_secret(Box::new(hub.client()), &pairing, name, &mut output);
            let (result, ()) = tokio::join!(read, async {
                wait_for("pending read", || !svc.list_pending().is_empty()).await;
                let id = svc.list_pending().remove(0).id;
                assert!(!seen.contains(&id));
                seen.push(id.clone());
                let pushes = push.take();
                assert_eq!(pushes.len(), 1);
                clean(&format!("{pushes:?}"));
                assert!(pushes[0].title.contains("Value goes to stdout"));
                assert_eq!(pushes[0].body, format!("{ORIGIN}/g/{id}"));
                assert_eq!(pushes[0].click.as_ref(), Some(&pushes[0].body));
                clean_state(
                    &std::fs::read_to_string(dir.join(format!("secret-grants/{id}.json")))
                        .expect("grant"),
                );
                let (_, index) = page(&broker, EMAIL, "/", None).await;
                clean(&index);
                assert!(index.contains(&format!("Read {name} to stdout")));
                let (status, html) = page(&broker, EMAIL, &format!("/g/{id}"), None).await;
                assert_eq!(status, StatusCode::OK);
                clean(&html);
                assert!(
                    html.contains("Value goes to stdout")
                        && html.contains(name)
                        && html.contains("<td>ci</td>")
                );
                assert!(!html.contains("Command") && !html.contains("Variables"));
                let uri = format!("/g/{id}/{action}");
                let (_, form) = html.split_once(&format!("action=\"{uri}\"")).expect("form");
                let csrf = form
                    .split_once("name=\"csrf\" value=\"")
                    .expect("csrf")
                    .1
                    .split('"')
                    .next()
                    .expect("value");
                assert_eq!(store.calls.lock().expect("calls").len(), before);
                let (status, body) = page(&broker, EMAIL, &uri, Some(format!("csrf={csrf}"))).await;
                clean(&body);
                assert_eq!(status, StatusCode::SEE_OTHER);
            });
            assert_eq!(
                store.calls.lock().expect("calls").len(),
                before + usize::from(action == "approve")
            );
            if name == "AUDIT_FAILURE" {
                std::fs::remove_file(store.audit_path.with_extension("blocked"))
                    .expect("restore audit");
            }
            if released {
                result.expect("approved read");
                assert_eq!(output, NPM_VALUE.as_bytes());
            } else {
                let err = result.expect_err("denied read");
                clean(&err.message());
                assert_eq!(err, RelayError::Denied);
                assert!(output.is_empty());
            }
        }
        clean_state(&std::fs::read_to_string(dir.join("secret-nonces.json")).expect("nonces"));

        let calls = store.calls.lock().expect("calls").len();
        // --bundle deploy: one member needs approval, so the whole bundle
        // waits for the required votes on the page, which shows the mapping.
        let script = format!("deploy.sh --prod #{}", "x".repeat(1006));
        assert_eq!(script.len(), 1024);
        let argv = run::parse_run_args(
            &["--shell", "/bin/sh", "--", &script].map(std::ffi::OsString::from),
            true,
        )
        .expect("shell")
        .argv;
        let bundle_cmd = run::command_line_digest(&argv).expect("digest");
        let client = hub.client();
        let waiting = tokio::spawn(async move {
            run::fetch_secrets(
                Box::new(client),
                &pairing,
                &Release::Bundle("deploy".into()),
                &bundle_cmd,
                &argv,
            )
            .await
        });
        let s = Arc::clone(&svc);
        wait_for("a pending grant", move || !s.list_pending().is_empty()).await;
        let id = svc.list_pending().remove(0).id;
        let path = format!("/g/{id}");
        let action = format!("{path}/approve");
        let (status, html) = page(&broker, EMAIL, &path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("<strong>deploy</strong>"), "{html}");
        assert!(html.contains("<code>NPM_CONFIG_TOKEN</code> from secret <code>NPM_TOKEN</code>"));
        assert!(html.contains("sh -c [redacted]"));
        assert!(!html.contains("deploy.sh"));
        assert!(!html.contains(&script));
        assert!(!html.contains(NPM_VALUE) && !html.contains(DEPLOY_VALUE));
        let csrf = vote_form(&html, &action);
        let (status, _) = page(&broker, EMAIL, &action, Some(format!("csrf={csrf}"))).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        if two_person {
            let other = "second@example.com";
            let (_, partial) = page(&broker, other, &path, None).await;
            assert!(partial.contains("1 of 2"));
            let csrf = vote_form(&partial, &action);
            let (status, error) = page(
                &broker,
                other,
                &action,
                Some(format!("csrf={csrf}&mode=remember")),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _) = page(&broker, EMAIL, &action, Some(format!("csrf={csrf}"))).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(!waiting.is_finished());
            assert_eq!(store.calls.lock().expect("calls").len(), calls);
            for shown in [partial, error] {
                for secret in [NPM_VALUE, DEPLOY_VALUE, &ci.to_hex()] {
                    assert!(!shown.contains(secret));
                }
            }
            let (_, fresh) = page(&broker, other, &path, None).await;
            let csrf = vote_form(&fresh, &action);
            let (status, _) = page(&broker, other, &action, Some(format!("csrf={csrf}"))).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
        }
        let mut values = waiting.await.expect("join").expect("bundle released");
        values.sort_by(|a, b| a.0.cmp(&b.0));
        let got: Vec<_> = values
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("DEPLOY_KEY", DEPLOY_VALUE),
                ("NPM_CONFIG_TOKEN", NPM_VALUE)
            ]
        );
        assert_eq!(store.calls.lock().expect("calls").len(), calls + 2);
        clean(&html);

        let (_, index) = page(&broker, EMAIL, "/", None).await;
        clean(&index);
        assert!(index.contains("Secret identity") && index.contains("<strong>ci</strong>"));
        let action = "/deny-list/add";
        let csrf = vote_form(&index, action);
        let fp = &broker.overview().pairings[0].fp_hex;
        assert!(index.contains(fp));
        for expected in [StatusCode::SEE_OTHER, StatusCode::FORBIDDEN] {
            let (status, body) =
                page(&broker, EMAIL, action, Some(format!("csrf={csrf}&fp={fp}"))).await;
            assert_eq!(status, expected);
            clean(&body);
        }
        let (_, revoked) = page(&broker, EMAIL, "/", None).await;
        assert!(revoked.contains("Revoked"));
        clean(&revoked);
        clean(&format!("{:?}", push.take()));

        let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap_or_default();
        clean(&audit);
        let rows: Vec<serde_json::Value> = audit
            .lines()
            .map(|s| serde_json::from_str(s).expect("audit"))
            .collect();
        let decisions: Vec<_> = rows
            .iter()
            .filter(|r| r["event"] == "secret_read" && r["outcome"] != "pending")
            .collect();
        assert_eq!(decisions.len(), reads.len());
        for (row, (name, action, released)) in decisions.iter().zip(reads) {
            assert_eq!(
                row["outcome"],
                if action == "approve" {
                    "approved"
                } else {
                    "denied"
                }
            );
            assert_eq!(row["by"], EMAIL);
            assert_eq!(row["identity"], "ci");
            assert_eq!(row["secret"], name);
            let events: Vec<_> = rows
                .iter()
                .filter(|r| r["request_id"] == row["request_id"] && r["event"] != "deny_sent")
                .collect();
            assert_eq!(events.len(), if released { 4 } else { 2 });
            assert_eq!(events[0]["outcome"], "pending");
            assert_eq!(events[1], *row);
            if released {
                assert_eq!(events[2]["event"], "secret_read_release_authorized");
                assert_eq!(events[2]["grant_id"], row["grant_id"]);
                assert_eq!(events[2]["destination"], "stdout");
                assert_eq!(events[3]["event"], "release");
                assert_eq!(events[3]["operation"], "secret_read");
                assert_eq!(events[3]["destination"], "stdout");
            }
        }
        // Two stdout reads and two environment releases; the listing is neither.
        let events = super::audit_events(&dir);
        let count = |name: &str| events.iter().filter(|e| *e == name).count();
        assert_eq!(count("canary"), 1, "{events:?}");
        assert_eq!(count("secret_vote"), if two_person { 6 } else { 5 });
        assert_eq!(count("secret_list"), 1, "{events:?}");
        assert_eq!(count("secret_read_release_authorized"), 2, "{events:?}");
        assert_eq!(count("release"), 4, "{events:?}");
    }
}

mod scoped_release {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::Arc;

    use aac_broker::broker::Broker;
    use aac_broker::config::Settings;
    use aac_broker::identities::{Bundle, Identity, IdentityGrant, credential_hash};
    use aac_broker::permission::Permission;
    use aac_broker::push::{Notifier, Recorder};
    use aac_broker::run::{self, RelayError};
    use aac_broker::secret_grant::SecretService;
    use aac_broker::secret_protocol::{Mapping, Release};
    use aac_broker::secret_store;
    use aac_broker::{relay, secrets, util, web};
    use aac_broker_server::server::body::RequestBody;
    use ap_client::Psk;
    use ap_proxy_protocol::IdentityKeyPair;
    use bytes::Bytes;
    use http::{Request, StatusCode, header};
    use http_body_util::{BodyExt, Empty, Full};
    use tower::ServiceExt;

    use super::{EMAIL, Hub, ITEM, ORIGIN, temp_dir, wait_for};

    const BUILD: &str = "11111111-1111-4111-8111-111111111111";
    const PUBLISH: &str = "22222222-2222-4222-8222-222222222222";
    const TOKEN: &str = "e2e-store-token-canary";
    const NPM_VALUE: &str = "e2e-npm-value-canary";
    const DEPLOY_VALUE: &str = "e2e-deploy-value-canary";
    const OTHER: &str = "e2e-wrong-scope-canary";

    fn assert_clean(text: &str) {
        for private in [
            TOKEN,
            NPM_VALUE,
            DEPLOY_VALUE,
            OTHER,
            BUILD,
            PUBLISH,
            "scope-build",
            "scope-publish",
        ] {
            assert!(!text.contains(private), "private store data escaped");
        }
    }

    // Run the relay test in isolation to configure the broker environment and
    // inspect its real process logs. The CLI deliberately writes secrets to stderr.
    fn run_with_store() {
        let dir = temp_dir("scoped-store");
        let bin = dir.join("store");
        std::fs::write(&bin, format!(r#"#!/bin/sh
set -eu
test "$BWS_ACCESS_TOKEN" = '{TOKEN}'
test -z "${{BOOPIE_BWS_PROJECTS+x}}"
test "$#" = 5 && test "$1 $2 $4 $5" = 'secret list --output json' || exit 1
printf '%s\n' "$3" >> "$0.calls"
echo "$BWS_ACCESS_TOKEN {NPM_VALUE} {DEPLOY_VALUE}" >&2
case "$3" in
  {BUILD}) echo '[{{"key":"NPM_TOKEN","value":"{NPM_VALUE}"}},{{"key":"MISSING_KEY","value":"{OTHER}"}}]' ;;
  {PUBLISH}) echo '[{{"key":"DEPLOY_KEY","value":"{DEPLOY_VALUE}"}},{{"key":"NPM_TOKEN","value":"{OTHER}"}}]' ;;
  *) exit 2 ;;
esac
"#)).expect("store stub");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let write = |file: &str, value: &str| {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(file))
                .expect("private file");
            file.write_all(value.as_bytes()).expect("write");
        };
        write("bws_token", TOKEN);
        let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
        command
            .args([
                "--no-capture",
                "--exact",
                "scoped_release::listing_a_mapping_and_an_approved_bundle_over_the_relay",
            ])
            .env("BOOPIE_TEST_STORE_DIR", &dir)
            .env("BOOPIE_BWS_BIN", &bin)
            .env_remove("BOOPIE_BWS_PROJECT")
            .env_remove("BWS_SERVER_URL")
            .env_remove("BOOPIE_SECRET_STORES_FILE")
            .env(
                "AAC_BROKER_AUDIT_SYSLOG",
                format!("unix:{}/audit.sock", dir.display()),
            )
            .env_remove("AAC_BROKER_AUDIT_SYSLOG_CA")
            .env_remove("AAC_BROKER_AUDIT_OTLP_URL")
            .env(
                "BOOPIE_BWS_PROJECTS",
                format!("scope-build={BUILD},scope-publish={PUBLISH}"),
            );
        let check = |cmd: &mut std::process::Command| {
            let result = cmd.output().expect("relay test");
            let stdout = String::from_utf8_lossy(&result.stdout);
            assert_clean(&stdout);
            assert_clean(&String::from_utf8_lossy(&result.stderr));
            assert!(
                result.status.success() && stdout.contains("1 passed"),
                "scoped relay test failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        };
        check(&mut command);

        // Repeat with an actual mixed registry and no legacy token. The
        // second scope has the same name, with a deliberately different value.
        std::fs::remove_file(dir.join("store.calls")).expect("calls");
        std::fs::remove_file(dir.join("audit.sock")).expect("socket");
        std::fs::remove_file(dir.join("bws_token")).expect("legacy token");
        write("store-token-build", TOKEN);
        write("store-value-deploy", DEPLOY_VALUE);
        write("store-value-other", OTHER);
        write("readers.json", &serde_json::json!({"named": {
            "scope-build": {"type":"bws","project":BUILD,"token_file":"store-token-build"},
            "scope-publish": {"type":"systemd","credentials":{
                "DEPLOY_KEY":"store-value-deploy", "MISSING_KEY":"store-value-missing", "NPM_TOKEN":"store-value-other"
            }}
        }}).to_string());
        command.env("BOOPIE_SECRET_STORES_FILE", dir.join("readers.json"));
        check(&mut command); // conflicting selectors must stop startup
        check(command.env_remove("BOOPIE_BWS_PROJECTS"));
    }

    /// The approval page, as the approver's browser sees it. A body makes
    /// it a same-origin form post.
    async fn page(broker: &Arc<Broker>, uri: &str, form: Option<String>) -> (StatusCode, String) {
        let req = Request::builder()
            .uri(uri)
            .header(web::APPROVER_HEADER, EMAIL);
        let req = match form {
            Some(form) => req
                .method("POST")
                .header(header::ORIGIN, ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(RequestBody::new(Full::new(Bytes::from(form)))),
            None => req.body(RequestBody::new(Empty::<Bytes>::new())),
        }
        .expect("request");
        let resp = web::router(Arc::clone(broker))
            .oneshot(req)
            .await
            .expect("infallible");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn listing_a_mapping_and_an_approved_bundle_over_the_relay() {
        let Some(store_dir) = std::env::var_os("BOOPIE_TEST_STORE_DIR") else {
            return run_with_store();
        };
        let creds = std::path::Path::new(&store_dir);
        if std::env::var_os("BOOPIE_SECRET_STORES_FILE").is_some()
            && std::env::var_os("BOOPIE_BWS_PROJECTS").is_some()
        {
            let error = secret_store::broker(creds)
                .err()
                .expect("conflicting selectors");
            assert_clean(&error);
            assert!(error.contains("conflicts"));
            return;
        }
        let calls = || std::fs::read_to_string(creds.join("store.calls")).unwrap_or_default();
        let dir = temp_dir("e2e-secrets");
        let item = secrets::parse_items(
            format!(r#"{{"{ITEM}": {{"label": "example item (e2e)", "fields": {{"password": "unused"}}}}}}"#)
                .as_bytes(),
        )
        .expect("items");
        let mac = Psk::generate();
        let ci = Psk::generate();
        let psks = secrets::parse_psks(
            format!(r#"{{"mac": "{}", "ci": "{}"}}"#, mac.to_hex(), ci.to_hex()).as_bytes(),
        )
        .expect("psks");
        let key = IdentityKeyPair::generate();
        let broker_fp = key.identity().fingerprint();
        let push = Arc::new(Recorder::default());
        let broker = Broker::new(
            Settings::new(ORIGIN),
            item,
            vec!["mac".into(), "ci".into()],
            &broker_fp,
            &dir,
            Arc::clone(&push) as Arc<dyn Notifier>,
        )
        .expect("broker");
        broker.set_identity_names(["ci".into()]);
        let grant = |secret: &str, scope: &str, permission| IdentityGrant {
            secret: secret.into(),
            scope: Some(scope.into()),
            two_person: false,
            step_up: false,
            readable: false,
            canary: None,
            permission,
        };
        let identity = Identity {
            name: "ci".into(),
            hash: credential_hash(&ci.to_hex()),
            grants: vec![
                grant("NPM_TOKEN", "scope-build", Permission::Always),
                grant("DEPLOY_KEY", "scope-publish", Permission::Approval),
                grant("OLD_KEY", "scope-publish", Permission::Never),
                grant("MISSING_KEY", "scope-publish", Permission::Always),
            ],
            bundles: vec![Bundle {
                name: "deploy".into(),
                secrets: vec![
                    Mapping {
                        env: "NPM_CONFIG_TOKEN".into(),
                        secret: "NPM_TOKEN".into(),
                    },
                    Mapping::same("DEPLOY_KEY"),
                ],
                permission: None,
            }],
        };
        let receiver = tokio::net::UnixDatagram::bind(creds.join("audit.sock")).expect("collector");
        broker
            .start_audit_sinks(aac_broker::audit::Sinks::broker(creds).expect("sinks"))
            .expect("start");
        let sources = secret_store::broker(creds).expect("sources");
        let publish_call = if std::env::var_os("BOOPIE_SECRET_STORES_FILE").is_some() {
            String::new()
        } else {
            format!("{PUBLISH}\n")
        };
        let svc = SecretService::open_scoped(
            &dir,
            vec![identity],
            sources,
            Arc::clone(&push) as Arc<dyn Notifier>,
            ORIGIN,
            broker.audit_log(),
            None,
        )
        .expect("secret service");
        broker.set_secret_service(Arc::clone(&svc));
        let hub = Hub::default();
        let factory: relay::ProxyFactory = {
            let hub = hub.clone();
            Box::new(move || Box::new(hub.client()))
        };
        tokio::spawn(relay::run(Arc::clone(&broker), key, psks, factory));
        let b = Arc::clone(&broker);
        wait_for("relay", move || b.relay_up()).await;

        let token_path = dir.join("identity-token");
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&token_path)
                .expect("token file");
            writeln!(file, "{}_{}", ci.to_hex(), util::fp_hex(&broker_fp)).expect("write");
        }
        let pairing = run::read_pairing(&token_path).expect("pairing");
        let pairing_secret = ci.to_hex();

        // boopie secrets: names and permissions, no value, nothing fetched.
        let listing = run::list_secrets(Box::new(hub.client()), &pairing)
            .await
            .expect("listing");
        let names: Vec<_> = listing
            .secrets
            .iter()
            .map(|s| (s.name.as_str(), s.permission))
            .collect();
        assert_eq!(
            names,
            [
                ("NPM_TOKEN", Permission::Always),
                ("DEPLOY_KEY", Permission::Approval),
                ("MISSING_KEY", Permission::Always)
            ]
        );
        assert_eq!(listing.bundles.len(), 1);
        assert_eq!(listing.bundles[0].name, "deploy");
        assert_eq!(listing.bundles[0].permission, Permission::Approval);
        assert_clean(&serde_json::to_string(&listing).expect("listing JSON"));
        assert!(calls().is_empty());

        // --secret VAR=NAME: always, so released at once, as VAR.
        let tool = ["tool".into()];
        let cmd = run::command_line_digest(&tool).expect("digest");
        let mapped = Release::Secrets(vec![Mapping {
            env: "NPM_CONFIG_TOKEN".into(),
            secret: "NPM_TOKEN".into(),
        }]);
        let values = run::fetch_secrets(Box::new(hub.client()), &pairing, &mapped, &cmd, &tool)
            .await
            .expect("mapped");
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, "NPM_CONFIG_TOKEN");
        assert_eq!(values[0].1.as_str(), NPM_VALUE);

        // A never grant is refused as a denial, and nothing is fetched.
        assert_eq!(calls(), format!("{BUILD}\n"));
        let never = Release::Secrets(vec![Mapping::same("OLD_KEY")]);
        let refused =
            run::fetch_secrets(Box::new(hub.client()), &pairing, &never, &cmd, &tool).await;
        assert_eq!(refused.err(), Some(RelayError::Denied));
        assert_eq!(calls(), format!("{BUILD}\n"));

        // A key available only in the wrong scope must not be returned, even
        // when the first member of this release was already fetched.
        let missing = Release::Secrets(vec![
            Mapping::same("NPM_TOKEN"),
            Mapping::same("MISSING_KEY"),
        ]);
        let Err(err) =
            run::fetch_secrets(Box::new(hub.client()), &pairing, &missing, &cmd, &tool).await
        else {
            panic!("partial release");
        };
        assert_clean(&format!("{err:?}"));
        assert_eq!(err, RelayError::Denied);
        let before = format!("{BUILD}\n{BUILD}\n{publish_call}");
        assert_eq!(calls(), before);

        // --bundle deploy: one member needs approval, so the whole bundle
        // waits for one approval on the page, which shows the mapping.
        let script = format!("deploy.sh --prod #{}", "command-canary".repeat(72));
        let script = &script[..1024];
        assert_eq!(script.len(), 1024);
        let argv = run::parse_run_args(
            &["--shell", "/bin/sh", "--", script].map(std::ffi::OsString::from),
            true,
        )
        .expect("shell")
        .argv;
        let bundle_cmd = run::command_line_digest(&argv).expect("digest");
        let expected_digest = bundle_cmd.clone();
        let client = hub.client();
        let waiting = tokio::spawn(async move {
            run::fetch_secrets(
                Box::new(client),
                &pairing,
                &Release::Bundle("deploy".into()),
                &bundle_cmd,
                &argv,
            )
            .await
        });
        let s = Arc::clone(&svc);
        wait_for("a pending grant", move || !s.list_pending().is_empty()).await;
        let id = svc.list_pending().remove(0).id;
        assert_eq!(calls(), before);
        assert_clean(
            &std::fs::read_to_string(dir.join("secret-grants").join(format!("{id}.json")))
                .expect("grant"),
        );
        let (status, html) = page(&broker, &format!("/g/{id}"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("<strong>deploy</strong>"), "{html}");
        assert!(html.contains("<code>NPM_CONFIG_TOKEN</code> from secret <code>NPM_TOKEN</code>"));
        assert!(html.contains("sh -c [redacted]"));
        assert!(html.contains(&expected_digest));
        assert!(!html.contains("deploy.sh") && !html.contains("command-canary"));
        let file =
            std::fs::read_to_string(dir.join(format!("secret-grants/{id}.json"))).expect("grant");
        assert!(!file.contains("command-canary") && !file.contains("deploy.sh"));
        assert!(!html.contains(NPM_VALUE) && !html.contains(DEPLOY_VALUE));
        assert_clean(&html);
        let at = html
            .find(&format!("action=\"/g/{id}/approve\""))
            .expect("approve form");
        let rest = &html[at..];
        let v = rest.find("name=\"csrf\" value=\"").expect("token") + 19;
        let csrf = &rest[v..v + rest[v..].find('"').expect("quote")];
        let (status, response) = page(
            &broker,
            &format!("/g/{id}/approve"),
            Some(format!("csrf={csrf}")),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_clean(&response);
        let mut values = waiting.await.expect("join").expect("bundle released");
        assert_eq!(calls(), format!("{before}{BUILD}\n{publish_call}"));
        values.sort_by(|a, b| a.0.cmp(&b.0));
        let got: Vec<_> = values
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("DEPLOY_KEY", DEPLOY_VALUE),
                ("NPM_CONFIG_TOKEN", NPM_VALUE)
            ]
        );
        let pushes = push.take();
        assert!(pushes.iter().any(|p| {
            p.body.contains("sh -c [redacted]")
                && p.click
                    .as_ref()
                    .is_some_and(|url| url.ends_with(&format!("/g/{id}")))
                && !p.body.contains(&id)
        }));
        assert_clean(&format!("{pushes:?}"));
        let audit = std::fs::read_to_string(dir.join("audit.log")).expect("audit");
        for value in [
            NPM_VALUE,
            DEPLOY_VALUE,
            "command-canary",
            "deploy.sh",
            &pairing_secret,
        ] {
            assert!(pushes.iter().all(|p| !p.body.contains(value)
                && !p.title.contains(value)
                && !p.click.as_deref().unwrap_or_default().contains(value)));
            assert!(!audit.contains(value), "the audit log holds a value");
        }
        assert_clean(&audit);
        // The listing is not audited as a release; the two releases are.
        let events = super::audit_events(&dir);
        let count = |name: &str| events.iter().filter(|e| *e == name).count();
        assert_eq!(count("secret_list"), 1, "{events:?}");
        assert_eq!(count("release"), 2, "{events:?}");
        let mut packet = vec![0; 65536];
        for line in audit.lines() {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                receiver.recv(&mut packet),
            )
            .await
            .expect("shipping deadline")
            .expect("shipped");
            let text = std::str::from_utf8(&packet[..n]).expect("syslog");
            assert_clean(text);
            assert!(text.ends_with(line));
        }
    }
}

// ---- boopie: the agent commands, as the real binary, against a running proxy ----

mod agent_commands {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
                "BOOPIE_PROFILE",
                "HOME",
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
    async fn secret_read_usage_and_pairing_errors_print_no_input() {
        let marker = "token-canary";
        let path = temp_dir("invalid-pairing").join("pairing");
        write_private(&path, marker);
        let env = [
            ("BOOPIE_IDENTITY_FILE", path.to_str().expect("path")),
            ("BOOPIE_RELAY_URL", "wss://relay.example.com"),
        ];
        for (args, code) in [
            (&["secret", "read"][..], 2),
            (&["secret", "read", "A=B"], 2),
            (&["secret", "read", "A", marker], 2),
            (&["secret", "read", "A", "-o", "json"], 2),
            (&["secret", "read", "A"], 1),
        ] {
            let output = boopie(args, &env).await;
            assert_eq!(output.status.code(), Some(code));
            assert!(output.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&output.stderr).contains(marker));
        }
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

        // A profile chosen on the command line must also work inside a
        // nested client, even when the default points elsewhere.
        let config_dir = session_dir.join(".config/boopie");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700))
            .expect("private config dir");
        let wrong = std::net::TcpListener::bind("127.0.0.1:0").expect("other proxy");
        let other_url = format!("http://{}", wrong.local_addr().expect("other addr"));
        let other_path = session_dir.join("other");
        let other_token = "ab".repeat(32);
        write_private(&other_path, &other_token);
        write_private(
            &config_dir.join("config.toml"),
            &format!(
                r#"default_profile = "other"
            [profiles.other]
            proxy_url = "{other_url}"
            session_file = "{}"
            [profiles.active]
            proxy_url = "{proxy_url}"
            session_file = "{session_path}"
            identity_file = "/not-used""#,
                other_path.display()
            ),
        );
        let home = session_dir.to_str().expect("home");
        let selected = [("HOME", home), ("BOOPIE_PROFILE", "active")];
        for args in [
            vec!["services"],
            vec!["check", "GET", &target("/v1/items")],
            vec!["status"],
        ] {
            let out = boopie(&args, &selected).await;
            assert!(out.status.success());
            outputs.push(out);
        }
        for command in ["run", "exec"] {
            let clean = command == "exec";
            let mut args = vec!["--profile", "active", command];
            if clean {
                args.push("--no-inherit-env");
            }
            args.extend(["--", env!("CARGO_BIN_EXE_boopie"), "status"]);
            let out = boopie(&args, &[("HOME", home), ("BOOPIE_PROFILE", "other")]).await;
            assert!(out.status.success());
            assert_eq!(json(&out)["session"]["id"], id.as_str());
            assert_eq!(json(&out)["token_source"], "BOOPIE_SESSION");
            outputs.push(out);
        }
        // Neither form of inherited session may borrow the default or
        // explicitly selected profile's proxy. Reject before starting a child.
        let file = ("BOOPIE_SESSION_FILE", session_path.as_str());
        let raw = ("BOOPIE_SESSION", token.as_str());
        let marker = session_dir.join("child-started");
        for inherited in [
            vec![("HOME", home), raw],
            vec![("HOME", home), file],
            vec![("HOME", home), file, raw, ("BOOPIE_PROXY_URL", "")],
        ] {
            for args in [
                vec!["status"],
                vec!["--profile", "other", "services"],
                vec![
                    "run",
                    "--profile",
                    "other",
                    "--",
                    "/bin/sh",
                    "-c",
                    ": > \"$HOME/child-started\"",
                ],
                vec!["exec", "--", "/bin/sh", "-c", ": > \"$HOME/child-started\""],
            ] {
                let out = boopie(&args, &inherited).await;
                assert_eq!(out.status.code(), Some(2));
                assert!(String::from_utf8_lossy(&out.stderr).contains("BOOPIE_PROXY_URL"));
                assert!(!marker.exists());
                outputs.push(out);
            }
        }
        // An explicit pair still wins, and the file outranks a stale token.
        let paired = boopie(
            &["status", "--profile", "other"],
            &[
                ("HOME", home),
                env[0],
                file,
                ("BOOPIE_SESSION", &other_token),
            ],
        )
        .await;
        assert!(paired.status.success());
        assert_eq!(json(&paired)["session"]["id"], id.as_str());
        assert_eq!(json(&paired)["token_source"], "BOOPIE_SESSION_FILE");
        outputs.push(paired);
        let mismatch = boopie(
            &["status", "--profile", "active"],
            &[("HOME", home), ("BOOPIE_PROXY_URL", &other_url)],
        )
        .await;
        assert!(!mismatch.status.success());
        outputs.push(mismatch);
        wrong.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            wrong
                .accept()
                .expect_err("wrong proxy was contacted")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );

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
        let bundle = boopie(&["exec", "--bundle", "deploy", "--", "true"], &env).await;
        assert_eq!(bundle.status.code(), Some(2));
        outputs.push(bundle);
        let both = boopie(
            &["run", "--secret", "A=B", "--bundle", "deploy", "--", "true"],
            &env,
        )
        .await;
        assert_eq!(both.status.code(), Some(2));
        outputs.push(both);

        // --no-inherit-env: PATH and what boopie sets, nothing from here.
        // (This output holds the token on purpose, so it is not in `outputs`.)
        let clean = boopie(&["exec", "--no-inherit-env", "--", "env"], &env).await;
        assert_eq!(clean.status.code(), Some(0));
        let mut keys: Vec<String> = String::from_utf8_lossy(&clean.stdout)
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k.to_owned()))
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "BOOPIE_PROXY_URL",
                "BOOPIE_SESSION",
                "HTTP_PROXY",
                "PATH",
                "http_proxy"
            ]
        );

        // --shell runs one string through the shell.
        let shelled = boopie(
            &[
                "exec",
                "--shell",
                "/bin/sh",
                "--",
                "test -n \"$BOOPIE_SESSION\" && exit 4",
            ],
            &env,
        )
        .await;
        assert_eq!(shelled.status.code(), Some(4));
        outputs.push(shelled);
        let split = boopie(&["exec", "--shell", "/bin/sh", "--", "exit", "4"], &env).await;
        assert_eq!(split.status.code(), Some(2));
        outputs.push(split);

        // secrets needs the relay and an identity credential.
        let missing_identity = boopie(
            &[
                "run",
                "--secret",
                "API_TOKEN",
                "--",
                "curl",
                "--user",
                "argv-canary",
            ],
            &env,
        )
        .await;
        assert!(!missing_identity.status.success());
        outputs.push(missing_identity);
        let unset = boopie(&["secrets"], &[]).await;
        assert_eq!(unset.status.code(), Some(2));
        outputs.push(unset);
        let extra = boopie(&["secrets", "NAME"], &[]).await;
        assert_eq!(extra.status.code(), Some(2));
        outputs.push(extra);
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
                assert!(!text.contains(&other_token), "the other token was printed");
                assert!(!text.contains(CREDENTIAL), "the credential was printed");
                assert!(!text.contains("up.token"), "the credential file was named");
                assert!(!text.contains("argv-canary"), "an argument was printed");
            }
        }
        let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
        assert!(!audit.contains(&token), "the audit log holds the token");
        assert!(
            !audit.contains(&other_token),
            "the audit log holds the other token"
        );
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

// ---- boopie config: the trust file and policy cases, as the real binary ----

mod config_commands {
    use std::process::{Output, Stdio};

    use super::temp_dir;

    const CANARY: &str = "e2e-config-credential-canary";

    fn example(name: &str) -> String {
        format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    /// The binary with no deployment around it: no credentials directory,
    /// no state directory, no proxy. `extra` is set on top.
    fn boopie(args: &[&str], extra: &[(&str, &str)]) -> Output {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_boopie"));
        cmd.args(args).stdin(Stdio::null());
        for key in [
            "BOOPIE_CONFIG",
            "CREDENTIALS_DIRECTORY",
            "STATE_DIRECTORY",
            "BOOPIE_PROXY_URL",
            "BOOPIE_SESSION_FILE",
            "BOOPIE_SESSION",
        ] {
            cmd.env_remove(key);
        }
        for (key, value) in extra {
            cmd.env(key, value);
        }
        cmd.output().expect("run boopie")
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

    #[test]
    fn excessive_grant_work_and_reports_exit_one_without_partial_output() {
        use serde_json::json;
        let dir = temp_dir("config-limits");
        let trust = dir.join("trust.json");
        let suite = dir.join("suite.json");
        let tools: Vec<_> = (0..900)
            .map(|i| json!({"name":format!("t{i}"),"path":"*","permission":"always"}))
            .collect();
        let config = json!({"vaults":[{"name":"v","services":[{
            "name":"s","host":"example.com","scheme":"https","permission":"always",
            "credential":{"header":"x","value_file":"t"},"tools":tools
        }]}]});
        std::fs::write(&trust, config.to_string()).expect("trust");
        let grants: Vec<_> = tools
            .iter()
            .map(|t| json!({"service":"s","tool":t["name"],"permission":"always"}))
            .collect();
        let call = json!({"method":"GET","url":"http://example.com/","expect":"allow"});
        for (grants, term) in [(grants, "grant matching"), (vec![], "matched tool names")] {
            let cases =
                json!({"session":{"vault":"v","grants":grants},"cases":vec![call.clone();4000]});
            std::fs::write(&suite, cases.to_string()).expect("cases");
            let out = boopie(
                &[
                    "config",
                    "test",
                    "--config",
                    &trust.to_string_lossy(),
                    &suite.to_string_lossy(),
                ],
                &[],
            );
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(err.lines().count(), 1);
            assert!(
                err.contains(term) && err.contains("split the file"),
                "{err}"
            );
        }
    }

    #[test]
    fn check_and_test_the_examples_without_a_deployment() {
        let trust = example("trust.json");
        let cases = example("policy-tests.json");
        let mut outputs = Vec::new();

        let checked = boopie(&["config", "check", "--config", &trust], &[]);
        assert_eq!(checked.status.code(), Some(0), "{checked:?}");
        assert_eq!(json(&checked)["vaults"][0]["name"], "agents");
        outputs.push(checked);

        let tested = boopie(
            &["config", "test", "--require-coverage", &cases, "-o", "json"],
            &[("BOOPIE_CONFIG", &trust)],
        );
        assert_eq!(tested.status.code(), Some(0), "{tested:?}");
        let report = json(&tested);
        assert_eq!(report["total"], 20);
        assert_eq!(report["uncovered"], serde_json::json!([]));
        assert_eq!(report["failed"], 0);
        outputs.push(tested);

        let dir = temp_dir("e2e-config");
        std::fs::write(dir.join("example-api.token"), CANARY).expect("canary");
        let creds = dir.to_string_lossy().into_owned();
        let failing = dir.join("cases.json");
        std::fs::write(
            &failing,
            r#"{"session":{"vault":"agents"},"cases":[
                {"method":"DELETE","url":"http://api.example.com/v1/items","expect":"allow"}
            ]}"#,
        )
        .expect("cases");
        let failed = boopie(
            &[
                "config",
                "test",
                "--config",
                &trust,
                &failing.to_string_lossy(),
                "-o",
                "table",
            ],
            &[
                ("CREDENTIALS_DIRECTORY", &creds),
                ("BOOPIE_SESSION", CANARY),
            ],
        );
        assert_eq!(failed.status.code(), Some(4), "{failed:?}");
        let text = String::from_utf8_lossy(&failed.stdout).into_owned();
        assert!(text.contains("want allow, got approval"), "{text}");
        outputs.push(failed);

        std::fs::write(
            &failing,
            r#"{"session":{"vault":"agents"},"cases":[
                {"method":"get","url":"http://api.example.com/v1/items","expect":"allow"}
            ]}"#,
        )
        .expect("lowercase case");
        let lowercase = boopie(
            &[
                "config",
                "test",
                "--config",
                &trust,
                &failing.to_string_lossy(),
            ],
            &[],
        );
        assert_eq!(lowercase.status.code(), Some(1));
        assert!(lowercase.stdout.is_empty());
        assert!(String::from_utf8_lossy(&lowercase.stderr).contains("cases[0].method:"));
        outputs.push(lowercase);

        let usage = boopie(&["config", "check"], &[]);
        assert_eq!(usage.status.code(), Some(2));
        outputs.push(usage);
        let invalid = boopie(&["config", "check", "--config", &cases], &[]);
        assert_eq!(invalid.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown field"));
        outputs.push(invalid);

        for out in &outputs {
            for stream in [&out.stdout, &out.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(!text.contains(CANARY), "a credential value was printed");
            }
        }
    }
}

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
        assert!(text.contains("deploy"), "{text}");
        assert!(text.contains(&public.fingerprint()), "{text}");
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
