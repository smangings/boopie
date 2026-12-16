//! A real `RemoteClient` (what `aac run` uses) against the broker, through an
//! in-memory relay. No network.

use std::collections::HashMap;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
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
    let mut psks =
        secrets::parse_psks(format!(r#"{{"mac": "{}"}}"#, psk.to_hex()).as_bytes()).expect("psks");
    psks.push(secrets::NamedPsk {
        name: aac_broker::identities::CHANNEL_NAME.into(),
        psk: aac_broker::identities::channel_psk(),
    });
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

struct OneSecret(String);

impl aac_broker::bws::SecretSource for OneSecret {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<zeroize::Zeroizing<String>, String>> + Send + 'a>> {
        let owned = self.0.clone();
        Box::pin(async move {
            if name == "FOO" {
                Ok(zeroize::Zeroizing::new(owned))
            } else {
                Err("missing".into())
            }
        })
    }
}

#[tokio::test]
async fn an_identity_token_is_released_only_to_the_pinned_broker() {
    let s = start().await;
    let svc = aac_broker::secret_grant::SecretService::open(
        &s.dir,
        aac_broker::identities::Store::memory(Vec::new()),
        Arc::new(OneSecret("value-from-store".into())),
        Arc::clone(&s.push) as Arc<dyn Notifier>,
        ORIGIN,
    )
    .expect("svc");
    let minted = svc
        .mint(
            "ci",
            vec![aac_broker::identities::IdentityGrant {
                secret: "FOO".into(),
                permission: aac_broker::permission::Permission::Always,
            }],
            None,
            &util::fp_hex(&s.broker_fp),
        )
        .expect("mint");
    s.broker.set_secret_service(Arc::clone(&svc));
    let parsed = aac_broker::identities::parse_token(&minted.token).expect("parse");
    let token = aac_broker::run::IdentityToken {
        secret: parsed.secret.clone(),
        fingerprint: parsed.fingerprint,
    };
    let proxy: Box<dyn ProxyClient> = Box::new(s.hub.client());
    let got = tokio::time::timeout(
        Duration::from_secs(5),
        aac_broker::run::fetch_secrets(proxy, &token, &["FOO".into()], &"ab".repeat(32), "tool"),
    )
    .await
    .expect("the release hung")
    .expect("released");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1.as_str(), "value-from-store");

    let mark = s.hub.count();
    let wrong = aac_broker::run::IdentityToken {
        secret: token.secret.clone(),
        fingerprint: IdentityFingerprint([7; 32]),
    };
    let proxy: Box<dyn ProxyClient> = Box::new(s.hub.client());
    let task = tokio::spawn(async move {
        let _ = aac_broker::run::fetch_secrets(
            proxy,
            &wrong,
            &["FOO".into()],
            &"ab".repeat(32),
            "tool",
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent_here = s
        .hub
        .sent
        .lock()
        .expect("lock")
        .iter()
        .skip(mark)
        .any(|(_, dest, _)| *dest == s.broker_fp);
    assert!(
        !sent_here,
        "a token pinned to another fingerprint was sent to this broker"
    );
    task.abort();
}
