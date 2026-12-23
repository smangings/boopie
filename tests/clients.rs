//! The official Smithy SDKs and their page adapters in `clients/`.
//!
//! `generated_clients_match_the_models` runs with every `cargo test`: a model
//! change without `scripts/regen-server` fails it.
//!
//! The other two tests are ignored by default because they need Node 22.18 or
//! newer, Python 3.12+ and the SDK dependencies/build (see README). CI runs them with
//! `cargo test --test clients -- --ignored`. They serve the real phone page and
//! admin page on loopback, each behind a stand-in login gate, and drive them
//! with the generated clients through `clients/typescript/test/e2e.ts` and
//! `clients/python/tests/e2e.py`.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::future::Future;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aac_broker::broker::{Broker, Status};
use aac_broker::config::Settings;
use aac_broker::console::{Console, OpenOpts, TrustConfig};
use aac_broker::push::Recorder;
use aac_broker::{secrets, util, web};
use aac_broker_server::server::body::{BoxBody, from_bytes};
use aac_broker_server::server::routing::IntoMakeService;
use ap_client::{CredentialQuery, CredentialRequestReply, IdentityFingerprint};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tower::Service;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const ITEM: &str = "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37";
const EMAIL: &str = "approver@example.com";
/// The pages' configured origins. The clients reach them over loopback and set
/// `Origin` to these, as they would behind a gate that terminates TLS.
const PAGE_ORIGIN: &str = "https://aac.example.com";
const CONSOLE_ORIGIN: &str = "https://boopie.example.com";

// ---- the generated files match their inputs ----

fn walk(root: &Path, dir: &Path, files: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("read source dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            if !matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some("dist-cjs" | "__pycache__")
            ) {
                walk(root, &path, files);
            }
        } else {
            files.insert(rel(root, &path));
        }
    }
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("under the root")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Offline check of both inputs and outputs. CI also runs the actual generators.
#[test]
fn generated_clients_match_the_models() {
    let root = Path::new(ROOT);
    let mut files = BTreeSet::from([
        "clients/smithy-build.json".to_owned(),
        "clients/codegen.sha256".to_owned(),
        "clients/codegen.txt".to_owned(),
        "scripts/regen-clients".to_owned(),
    ]);
    for dir in [
        "model",
        "clients/typescript/generated",
        "clients/python/boopie_approval",
        "clients/python/boopie_console",
    ] {
        walk(root, &root.join(dir), &mut files);
    }
    let manifest =
        std::fs::read_to_string(root.join("clients/generated.sha256")).expect("client manifest");
    let mut expected = manifest.lines();
    for file in files {
        let hash = hex::encode(Sha256::digest(
            std::fs::read(root.join(&file)).expect("SDK file"),
        ));
        assert!(
            expected.next() == Some(format!("{hash}  {file}").as_str()),
            "stale SDK manifest at {file}: run scripts/regen-clients"
        );
    }
    assert!(
        expected.next().is_none(),
        "missing SDK files: run scripts/regen-clients"
    );
}

// ---- the clients against the real pages ----

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("aac-broker-tests")
        .join(format!("{name}-{}", util::random_hex(8)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

fn write_private(path: &Path, text: &str) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("file");
    file.write_all(text.as_bytes()).expect("write");
}

// Kept in memory only. Never derive Debug: the token page holds a real session token.
struct Exchange {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    status: StatusCode,
    reply_headers: HeaderMap,
    reply: Bytes,
}

type Traffic = Arc<Mutex<Vec<Exchange>>>;

/// A stand-in login gate: `Authorization: Bearer <token>` or a 401 page. It
/// drops any `X-Approver-Email` the client sent and sets its own, as a real
/// gate must.
#[derive(Clone)]
struct Gate<S> {
    inner: S,
    expect: Arc<str>,
    traffic: Traffic,
}

impl<S, B> Service<Request<B>> for Gate<S>
where
    S: Service<Request<Full<Bytes>>, Response = Response<BoxBody>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::fmt::Debug,
{
    type Response = Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<BoxBody>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let mut gate = self.clone();
        Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            let body = body.collect().await.expect("request body").to_bytes();
            let method = parts.method.clone();
            let uri = parts.uri.clone();
            let headers = parts.headers.clone();
            let signed_in = headers
                .get(header::AUTHORIZATION)
                .is_some_and(|v| v.as_bytes() == format!("Bearer {}", gate.expect).as_bytes());
            let resp = if signed_in {
                parts
                    .headers
                    .insert(web::APPROVER_HEADER, HeaderValue::from_static(EMAIL));
                gate.inner
                    .call(Request::from_parts(parts, Full::new(body.clone())))
                    .await?
            } else {
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .body(from_bytes(Bytes::from_static(
                        b"<!doctype html><html><body><p>Sign in first.</p></body></html>",
                    )))
                    .expect("401 page")
            };
            let (parts, reply) = resp.into_parts();
            let reply = reply.collect().await.expect("response body").to_bytes();
            gate.traffic.lock().expect("gate traffic").push(Exchange {
                method,
                uri,
                headers,
                body,
                status: parts.status,
                reply_headers: parts.headers.clone(),
                reply: reply.clone(),
            });
            Ok(Response::from_parts(parts, from_bytes(reply)))
        })
    }
}

async fn listen() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    (listener, url)
}

struct Pages {
    broker: Arc<Broker>,
    console: Arc<Console>,
    page_url: String,
    console_url: String,
    gate: String,
    secret: String,
    state: PathBuf,
    broker_dir: PathBuf,
    traffic: Traffic,
    pushes: Arc<Recorder>,
}

async fn pages() -> Pages {
    let traffic = Traffic::default();
    let pushes = Arc::new(Recorder::default());
    let gate = util::random_hex(16);
    let expect: Arc<str> = Arc::from(gate.as_str());

    let (page_listener, page_url) = listen().await;
    let broker_dir = temp_dir("clients-broker");
    // Generated per run; not a real secret.
    let secret = format!("0.{}", util::random_hex(16));
    let item = secrets::parse_items(
        format!(r#"{{"{ITEM}": {{"label": "example item (clients)", "fields": {{"password": "{secret}"}}}}}}"#)
            .as_bytes(),
    )
    .expect("items");
    let broker = Broker::new(
        Settings::new(PAGE_ORIGIN),
        item,
        vec!["mac".into()],
        &IdentityFingerprint([9; 32]),
        &broker_dir,
        pushes.clone(),
    )
    .expect("broker");
    let page = Gate {
        inner: web::router(Arc::clone(&broker)),
        expect: Arc::clone(&expect),
        traffic: traffic.clone(),
    };
    tokio::spawn(async move {
        let _ = aac_broker_server::serve(page_listener, IntoMakeService::new(page))
            .configure_hyper(|b| b.http1_only())
            .await;
    });

    let (console_listener, console_url) = listen().await;
    let state = temp_dir("clients-state");
    let creds = temp_dir("clients-creds");
    write_private(&creds.join("up.token"), "clients-credential-canary");
    let config = TrustConfig::parse(
        br#"{"vaults":[{"name":"lab","session_templates":[{"name":"review","services":["up"],"hours":1}],
            "services":[{"name":"up","host":"api.example.com","scheme":"https",
            "credential":{"header":"authorization","prefix":"Bearer ","value_file":"up.token"},
            "permission":"always"}]}]}"#,
    )
    .expect("config");
    let mut opts = OpenOpts::new(CONSOLE_ORIGIN, "127.0.0.1:9");
    opts.notifier = Some(pushes.clone());
    let console = Console::open(config, &state, &creds, opts).expect("console");
    let admin = Gate {
        inner: aac_broker::console::router(Arc::clone(&console)),
        expect,
        traffic: traffic.clone(),
    };
    tokio::spawn(async move {
        let _ = boopie_console_server::serve(console_listener, IntoMakeService::new(admin))
            .configure_hyper(|b| b.http1_only())
            .await;
    });

    Pages {
        broker,
        console,
        page_url,
        console_url,
        gate,
        secret,
        state,
        broker_dir,
        traffic,
        pushes,
    }
}

/// A waiting request on the phone page, as the relay would deliver it.
fn ask(
    broker: &Arc<Broker>,
    n: u8,
    reason: &str,
) -> (String, oneshot::Receiver<CredentialRequestReply>) {
    let fp = IdentityFingerprint([n; 32]);
    let query = CredentialQuery::Id(format!("{ITEM}::{reason}"));
    let request_id = format!("req-{}", util::random_hex(4));
    broker.on_handshake(&fp, Some("mac"));
    broker.on_requested(&fp, &query, &request_id);
    let (tx, rx) = oneshot::channel();
    broker.on_request(query, fp, tx);
    let id = broker
        .overview()
        .requests
        .into_iter()
        .find(|r| r.status == Status::Waiting && r.fp_hex == hex::encode([n; 32]))
        .map(|r| r.id)
        .expect("waiting request");
    (id, rx)
}

async fn run(program: &str, args: &[&str], dir: &str, env: Vec<(&str, String)>) -> Output {
    let program = program.to_owned();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let dir = Path::new(ROOT).join(dir);
    let env: Vec<(String, String)> = env.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    let (canary, proxy) = listen().await;
    let output = tokio::task::spawn_blocking(move || {
        let mut cmd = std::process::Command::new(&program);
        cmd.args(&args).current_dir(&dir).stdin(Stdio::null());
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            cmd.env(key, &proxy);
        }
        cmd.env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("NODE_USE_ENV_PROXY", "1");
        for (key, value) in &env {
            cmd.env(key, value);
        }
        cmd.output()
            .unwrap_or_else(|e| panic!("cannot run {program} ({}); it must be on PATH", e.kind()))
    });
    tokio::select! {
        biased;
        _ = canary.accept() => panic!("client contacted the ambient proxy"),
        result = output => result.expect("join"),
    }
}

fn report(out: &Output) -> serde_json::Value {
    // Never dump unverified child output, even if the script failed.
    assert!(out.status.success(), "client run failed: {}", out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(stdout.lines().last().unwrap_or_default()).expect("JSON report")
}

fn assert_clean(out: &Output, p: &Pages, id: &str, hash: &str) {
    let traffic = p.traffic.lock().expect("gate traffic");
    let token_path = format!("/sessions/{id}/token");
    let token_page = traffic
        .iter()
        .find(|x| {
            x.method == Method::GET && x.uri == token_path.as_str() && x.status == StatusCode::OK
        })
        .expect("token response");
    let token = std::str::from_utf8(&token_page.reply)
        .expect("HTML")
        .split_once("<code>")
        .and_then(|(_, tail)| tail.split_once("</code>"))
        .expect("token on page")
        .0;
    assert_eq!(token.len(), 64);
    assert!(
        hex::encode(Sha256::digest(token)) == hash,
        "script read a different token"
    );

    // Exact substring matches, including values adjacent to other hex digits.
    let check_values = |surface: &str, text: &str| {
        assert!(!text.contains(&p.gate), "gate credential in {surface}");
        assert!(!text.contains(&p.secret), "released secret in {surface}");
        assert!(
            !text.contains("clients-credential-canary"),
            "upstream credential in {surface}"
        );
    };
    let clean = |surface: &str, bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        check_values(surface, &text);
        assert!(!text.contains(token), "session token in {surface}");
    };
    for x in traffic.iter() {
        clean("URI", x.uri.to_string().as_bytes());
        clean("request body", &x.body);
        for (name, value) in &x.headers {
            clean("request header name", name.as_str().as_bytes());
            if name == header::AUTHORIZATION {
                assert!(
                    value.as_bytes() == format!("Bearer {}", p.gate).as_bytes(),
                    "unexpected authorization"
                );
            } else {
                clean("request header", value.as_bytes());
            }
        }
        for (name, value) in &x.reply_headers {
            clean("response header name", name.as_str().as_bytes());
            clean("response header", value.as_bytes());
        }
        if std::ptr::eq(x, token_page) {
            check_values("token page", &String::from_utf8_lossy(&x.reply));
        } else {
            clean("response body", &x.reply);
        }
    }
    clean("stdout", &out.stdout);
    clean("stderr", &out.stderr);
    for dir in [&p.state, &p.broker_dir] {
        let audit = std::fs::read(dir.join("audit.log")).expect("audit log");
        assert!(!audit.is_empty());
        clean("audit log", &audit);
    }
    let sessions = std::fs::read_to_string(p.state.join("sessions.json")).expect("sessions.json");
    clean("sessions.json", sessions.as_bytes());
    assert!(sessions.contains(hash), "the client read the real token");
    let pushes = p.pushes.take();
    assert!(!pushes.is_empty(), "no approval push recorded");
    for push in pushes {
        clean("push title", push.title.as_bytes());
        clean("push body", push.body.as_bytes());
        if let Some(click) = push.click {
            clean("push link", click.as_bytes());
        }
    }
}

async fn check(program: &str, args: &[&str], dir: &str, p: &Pages, approve: bool) {
    let (request, rx) = ask(&p.broker, if approve { 1 } else { 2 }, "client e2e");
    let env = vec![
        ("BOOPIE_E2E_PAGE", p.page_url.clone()),
        ("BOOPIE_E2E_CONSOLE", p.console_url.clone()),
        ("BOOPIE_E2E_PAGE_ORIGIN", PAGE_ORIGIN.to_owned()),
        ("BOOPIE_E2E_CONSOLE_ORIGIN", CONSOLE_ORIGIN.to_owned()),
        ("BOOPIE_E2E_GATE", p.gate.clone()),
        ("BOOPIE_E2E_REQUEST", request.clone()),
        (
            "BOOPIE_E2E_DECISION",
            if approve { "approve" } else { "deny" }.to_owned(),
        ),
        ("BOOPIE_E2E_SERVICE", "lab/up".to_owned()),
    ];
    let out = run(program, args, dir, env).await;
    let report = report(&out);
    let hash = report["session"]["token_sha256"]
        .as_str()
        .expect("token hash");

    let reply = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("reply in time")
        .expect("reply");
    assert_eq!(reply.approved, approve);
    assert_eq!(reply.credential.is_some(), approve);
    if let Some(credential) = reply.credential {
        assert!(credential.password.as_deref().map(|s| s.as_str()) == Some(p.secret.as_str()));
    }
    let id = report["session"]["id"].as_str().expect("session id");
    assert_clean(&out, p, id, hash);
    assert_eq!(report["request"]["location"], format!("/r/{request}"));
    let view = p.console.session(id).expect("session");
    assert_eq!(view.label, "client e2e");
    assert_eq!(view.services, ["up"]);
    assert!(
        view.grants
            .iter()
            .any(|g| g.service == "up" && g.tool.is_none()),
        "the client granted the service"
    );
    assert!(view.stopped, "the client ended the session");
}

#[tokio::test]
#[ignore = "needs Node 22.18+ and npm run check; CI runs it with --ignored"]
async fn typescript_client_against_the_pages() {
    let p = pages().await;
    check("node", &["test/e2e.ts"], "clients/typescript", &p, true).await;
}

#[tokio::test]
#[ignore = "needs Python 3.12+ and the Smithy dependencies; CI runs it with --ignored"]
async fn python_client_against_the_pages() {
    let p = pages().await;
    check(
        "python3",
        &["-I", "tests/e2e.py"],
        "clients/python",
        &p,
        false,
    )
    .await;
}
