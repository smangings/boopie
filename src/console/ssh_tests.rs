//! The SSH and git signing routes, end to end through the proxy listener,
//! and checks that key material and the session token stay out of every
//! output.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::agent_api::{GIT_SIGN_ROUTE, SSH_SIGN_ROUTE};
use crate::secret_store::SecretSource;
use crate::push::{Notifier, Recorder};
use crate::ssh::{self, PrivateKey, PublicKey, Writer};
use crate::testutil::{temp_dir, write_private};

use super::{ApprovalState, ApprovalView, Console, OpenOpts, Picked, TrustConfig};

const EMAIL: &str = "a@example.com";

fn seed(n: u8) -> PrivateKey {
    PrivateKey::from_seed(&[n; 32])
}

/// The user key the trust file names, its host key, and a stray key.
const USER: u8 = 11;
const HOST: u8 = 12;
const OTHER_HOST: u8 = 13;
const STORE_KEY: u8 = 14;
/// In the vault but not in the session.
const UNPICKED: u8 = 15;
const HOP: u8 = 16;
const BLOCKED_HOP: u8 = 17;

struct Fixture {
    console: Arc<Console>,
    proxy: std::net::SocketAddr,
    token: String,
    id: String,
    state: std::path::PathBuf,
    creds: std::path::PathBuf,
    config_path: std::path::PathBuf,
    json: String,
    push: Arc<Recorder>,
    key_text: Zeroizing<String>,
    store_text: Zeroizing<String>,
}

#[derive(Default)]
struct FetchGate {
    started: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

struct Store {
    text: Zeroizing<String>,
    gate: Option<Arc<FetchGate>>,
}

impl SecretSource for Store {
    fn fetch<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            if name == "store_key" {
                if let Some(gate) = &self.gate {
                    gate.started.notify_one();
                    gate.resume.notified().await;
                }
                Ok(self.text.clone())
            } else {
                Err(format!("{name} is not in the store"))
            }
        })
    }
}

async fn fixture(permission: &str, wait: Duration, store_seed: u8) -> Fixture {
    fixture_with_gate(permission, wait, store_seed, None).await
}

async fn fixture_with_gate(
    permission: &str,
    wait: Duration,
    store_seed: u8,
    gate: Option<Arc<FetchGate>>,
) -> Fixture {
    let state = temp_dir("boopie-ssh-state");
    let creds = temp_dir("boopie-ssh-creds");
    let key_text = seed(USER).to_openssh("deploy@example.com");
    write_private(&creds.join("deploy.key"), key_text.as_bytes());
    write_private(
        &creds.join("unpicked.key"),
        seed(UNPICKED).to_openssh("").as_bytes(),
    );
    let store_text = seed(store_seed).to_openssh("");
    let json = format!(
        r#"{{"vaults":[{{"name":"lab","ssh_keys":[
            {{"name":"deploy","value_file":"deploy.key","public_key":"{user}",
              "hosts":[{{"name":"build","host_key":"{host}","users":["deploy"],"permission":"{permission}"}},
                       {{"name":"jump","host_key":"{hop}","users":["other"],"permission":"always"}},
                       {{"name":"blocked","host_key":"{blocked}","permission":"never"}}],
              "repos":[{{"repo":"example.com/team/*","permission":"{permission}"}}]}},
            {{"name":"stored","secret":"store_key","public_key":"{stored}",
              "repos":[{{"repo":"*","permission":"always"}}]}},
            {{"name":"unpicked","value_file":"unpicked.key","public_key":"{unpicked}",
              "repos":[{{"repo":"*","permission":"always"}}]}}
        ]}}]}}"#,
        user = seed(USER).public().line(""),
        host = seed(HOST).public().line(""),
        hop = seed(HOP).public().line(""),
        blocked = seed(BLOCKED_HOP).public().line(""),
        stored = seed(STORE_KEY).public().line(""),
        unpicked = seed(UNPICKED).public().line(""),
    );
    finish_fixture(
        json,
        wait,
        store_text,
        key_text,
        state,
        creds,
        gate,
        false,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_fixture(
    json: String,
    wait: Duration,
    store_text: Zeroizing<String>,
    key_text: Zeroizing<String>,
    state: std::path::PathBuf,
    creds: std::path::PathBuf,
    gate: Option<Arc<FetchGate>>,
    break_glass: bool,
    schedule: Option<crate::schedule::Schedule>,
) -> Fixture {
    let config = TrustConfig::parse(json.as_bytes()).expect("config");
    let config_path = temp_dir("boopie-ssh-config").join("trust.json");
    std::fs::write(&config_path, json.as_bytes()).expect("config file");
    let push = Arc::new(Recorder::default());
    let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
    opts.approval_wait = wait;
    opts.notifier = Some(Arc::clone(&push) as Arc<dyn Notifier>);
    opts.config_path = Some(config_path.clone());
    opts.break_glass = break_glass;
    if let Some(schedule) = schedule {
        opts.schedule = schedule;
    }
    opts.secret_store = Some(Arc::new(Store {
        text: store_text.clone(),
        gate,
    }));
    let console = Console::open(config, &state, &creds, opts).expect("console");
    let picked = Picked {
        services: Vec::new(),
        ssh_keys: vec!["deploy".into(), "stored".into()],
    };
    let id = console
        .create_session_with("agent", EMAIL, "lab", &picked, 2)
        .expect("session");
    let token = console.take_reveal(&id, EMAIL).expect("token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy");
    let proxy = listener.local_addr().expect("proxy addr");
    let background = Arc::clone(&console);
    tokio::spawn(async move {
        super::serve_proxy(background, listener).await;
    });
    Fixture {
        console,
        proxy,
        token,
        id,
        state,
        creds,
        config_path,
        json,
        push,
        key_text,
        store_text,
    }
}

async fn fixture_json(json: String, wait: Duration) -> Fixture {
    let state = temp_dir("boopie-ssh-state");
    let creds = temp_dir("boopie-ssh-creds");
    let key_text = seed(USER).to_openssh("deploy@example.com");
    write_private(&creds.join("deploy.key"), key_text.as_bytes());
    write_private(
        &creds.join("unpicked.key"),
        seed(UNPICKED).to_openssh("").as_bytes(),
    );
    write_private(&creds.join("up.token"), b"up-value\n");
    let store_text = seed(STORE_KEY).to_openssh("");
    finish_fixture(
        json, wait, store_text, key_text, state, creds, None, false, None,
    )
    .await
}

async fn post(fix: &Fixture, path: &str, token: Option<&str>, body: &str) -> String {
    let auth = token
        .map(|t| format!("Proxy-Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: proxy.example\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut sock = TcpStream::connect(fix.proxy).await.expect("connect");
    sock.write_all(request.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.expect("read");
    String::from_utf8(buf).expect("utf-8")
}

fn status(response: &str) -> u16 {
    response
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status line")
}

fn decision(response: &str) -> String {
    response
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("x-boopie-decision")
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default()
}

fn body_json(response: &str) -> serde_json::Value {
    let (_, body) = response.split_once("\r\n\r\n").expect("body");
    serde_json::from_str(body).expect("json body")
}

fn userauth(sid: &[u8], user: &str, key: &PublicKey) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(sid)
        .u8(50)
        .string(user.as_bytes())
        .string(b"ssh-connection")
        .string(b"publickey")
        .bool(true)
        .string(b"ssh-ed25519")
        .string(&key.blob());
    w.into_bytes()
}

fn binding(host: u8, sid: &[u8], forwarding: bool) -> serde_json::Value {
    let key = seed(host);
    json!({
        "host_key": STANDARD.encode(key.public().blob()),
        "session_id": STANDARD.encode(sid),
        "signature": STANDARD.encode(key.sign(sid)),
        "forwarding": forwarding,
    })
}

/// A login body for `user` on the host with key `host`, bound the way
/// OpenSSH binds it: the host signs the session id.
fn login_body(user: &str, host: u8) -> (String, Vec<u8>) {
    let sid = format!("session-{host}-{user}").into_bytes();
    let data = userauth(&sid, user, &seed(USER).public());
    let body = json!({
        "public_key": STANDARD.encode(seed(USER).public().blob()),
        "data": STANDARD.encode(&data),
        "binds": [binding(host, &sid, false)],
    });
    (body.to_string(), data)
}

const COMMIT: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Agent <agent@example.com> 1700000000 +0000\ncommitter Agent <agent@example.com> 1700000000 +0000\n\nFix the build\n";

fn git_body(key: u8, repo: &str) -> String {
    json!({
        "public_key": STANDARD.encode(seed(key).public().blob()),
        "namespace": "git",
        "repo": repo,
        "payload": STANDARD.encode(COMMIT),
    })
    .to_string()
}

async fn waiting(console: &Console) -> ApprovalView {
    for _ in 0..200 {
        if let Some(approval) = console
            .approvals_for(EMAIL)
            .into_iter()
            .find(|a| a.state == ApprovalState::Waiting)
        {
            return approval;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no approval is waiting");
}

async fn admin_page(console: &Arc<Console>, path: &str) -> String {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let req = http::Request::builder()
        .method("GET")
        .uri(path)
        .header(crate::gate::APPROVER_HEADER, EMAIL)
        .body(boopie_console_server::server::body::RequestBody::new(
            http_body_util::Empty::<bytes::Bytes>::new(),
        ))
        .expect("request");
    let resp = super::router(Arc::clone(console))
        .oneshot(req)
        .await
        .expect("infallible");
    assert_eq!(resp.status(), 200, "{path}");
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf-8")
}

fn audit_text(fix: &Fixture) -> String {
    std::fs::read_to_string(fix.state.join(crate::audit::AUDIT_FILE)).expect("audit log")
}

/// Every form the private keys and the token could leak in.
fn secrets(fix: &Fixture) -> Vec<String> {
    let mut out = vec![
        fix.token.clone(),
        STANDARD.encode(&fix.token),
        fix.key_text.to_string(),
    ];
    for text in [&fix.key_text, &fix.store_text] {
        out.extend(
            text.lines()
                .filter(|line| !line.starts_with("-----"))
                .map(str::to_string),
        );
    }
    for n in [USER, STORE_KEY, HOP, BLOCKED_HOP] {
        out.push(STANDARD.encode([n; 32]));
        out.push(format!("{n:02x}").repeat(32));
    }
    out
}

fn assert_clean(fix: &Fixture, label: &str, text: &str) {
    for secret in secrets(fix) {
        assert!(
            !text.contains(&secret),
            "{label} shows key material or the token"
        );
    }
}

#[tokio::test]
async fn an_allowed_login_signs_the_userauth_data_once_bound_to_the_host() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    let (body, data) = login_body("deploy", HOST);
    let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&reply), 200, "{reply}");
    let blob = STANDARD
        .decode(body_json(&reply)["signature"].as_str().expect("signature"))
        .expect("base64");
    seed(USER)
        .public()
        .verify(&blob, &data)
        .expect("the signature verifies");
    let audit = audit_text(&fix);
    assert!(audit.contains("\"event\":\"ssh_sign\""), "{audit}");
    assert!(audit.contains("\"ssh_host\":\"build\""), "{audit}");
    assert!(
        audit.contains(&seed(HOST).public().fingerprint()),
        "{audit}"
    );
    assert!(audit.contains("\"user\":\"deploy\""), "{audit}");
    assert!(
        audit.contains(&seed(USER).public().fingerprint()),
        "{audit}"
    );
    assert_clean(&fix, "the reply", &reply);
    assert_clean(&fix, "the audit log", &audit);
}

#[tokio::test]
async fn a_git_signature_comes_back_armored_and_verifies() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    let reply = post(
        &fix,
        GIT_SIGN_ROUTE,
        Some(&fix.token),
        &git_body(USER, "example.com/team/project"),
    )
    .await;
    assert_eq!(status(&reply), 200, "{reply}");
    let armored = body_json(&reply)["signature"]
        .as_str()
        .expect("signature")
        .to_string();
    assert!(
        armored.starts_with("-----BEGIN SSH SIGNATURE-----\n"),
        "{armored}"
    );
    let audit = audit_text(&fix);
    assert!(
        audit.contains("\"repo\":\"example.com/team/project\""),
        "{audit}"
    );
    assert!(audit.contains("\"object\":\"commit\""), "{audit}");
    // The commit message is the approver's to read, not the log's.
    assert!(!audit.contains("Fix the build"), "{audit}");

    // The key from the secret store signs too, fetched on this request.
    let reply = post(
        &fix,
        GIT_SIGN_ROUTE,
        Some(&fix.token),
        &git_body(STORE_KEY, "example.com/any/where"),
    )
    .await;
    assert_eq!(status(&reply), 200, "{reply}");
    assert_clean(&fix, "the reply", &reply);
    assert_clean(&fix, "the audit log", &audit_text(&fix));

    if std::process::Command::new("ssh-keygen")
        .arg("-?")
        .output()
        .is_err()
    {
        return;
    }
    let dir = temp_dir("boopie-ssh-verify");
    let signers = dir.join("allowed");
    std::fs::write(
        &signers,
        format!("agent@example.com {}\n", seed(USER).public().line("")),
    )
    .expect("signers");
    std::fs::write(dir.join("sig"), &armored).expect("sig");
    let mut child = std::process::Command::new("ssh-keygen")
        .args(["-Y", "verify", "-n", "git", "-I", "agent@example.com", "-f"])
        .arg(&signers)
        .arg("-s")
        .arg(dir.join("sig"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("ssh-keygen");
    {
        use std::io::Write;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(COMMIT)
            .expect("payload");
    }
    assert!(child.wait().expect("wait").success());
}

#[tokio::test]
async fn refusals_say_why_and_sign_nothing() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    let (body, _) = login_body("deploy", HOST);

    let no_token = post(&fix, SSH_SIGN_ROUTE, None, &body).await;
    assert_eq!(status(&no_token), 407, "{no_token}");
    let wrong = post(&fix, SSH_SIGN_ROUTE, Some("not-a-token"), &body).await;
    assert_eq!(status(&wrong), 407, "{wrong}");
    assert_eq!(decision(&wrong), "unauthenticated");

    let garbage = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), "{\"x\":1}").await;
    assert_eq!(status(&garbage), 400, "{garbage}");
    assert_eq!(decision(&garbage), "bad_request");

    let other_host = post(
        &fix,
        SSH_SIGN_ROUTE,
        Some(&fix.token),
        &login_body("deploy", OTHER_HOST).0,
    )
    .await;
    assert_eq!(status(&other_host), 403, "{other_host}");
    assert_eq!(decision(&other_host), "denied");

    let other_user = post(
        &fix,
        SSH_SIGN_ROUTE,
        Some(&fix.token),
        &login_body("root", HOST).0,
    )
    .await;
    assert_eq!(status(&other_user), 403, "{other_user}");

    let other_repo = post(
        &fix,
        GIT_SIGN_ROUTE,
        Some(&fix.token),
        &git_body(USER, "example.com/elsewhere/project"),
    )
    .await;
    assert_eq!(status(&other_repo), 403, "{other_repo}");

    let unpicked = post(
        &fix,
        GIT_SIGN_ROUTE,
        Some(&fix.token),
        &git_body(UNPICKED, "example.com/a"),
    )
    .await;
    assert_eq!(status(&unpicked), 403, "{unpicked}");

    // An SSHSIG blob through the agent route is refused: git signing has
    // its own route, where the console sees what it signs.
    let sshsig = json!({
        "public_key": STANDARD.encode(seed(USER).public().blob()),
        "data": STANDARD.encode(ssh::sshsig_signed_data("git", COMMIT)),
    })
    .to_string();
    let refused = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &sshsig).await;
    assert_eq!(status(&refused), 403, "{refused}");

    let audit = audit_text(&fix);
    assert!(!audit.contains("\"event\":\"ssh_sign\""), "{audit}");
    for reason in [
        "host_not_allowed",
        "user_not_allowed",
        "repo_not_allowed",
        "key_not_in_session",
        "use_git_sign",
    ] {
        assert!(
            audit.contains(&format!("\"reason\":\"{reason}\"")),
            "{reason}: {audit}"
        );
    }
    for reply in [
        no_token, wrong, garbage, other_host, other_user, other_repo, unpicked, refused,
    ] {
        assert_clean(&fix, "a refusal", &reply);
    }
    assert_clean(&fix, "the audit log", &audit);
}

#[tokio::test]
async fn invalid_or_disallowed_hops_never_sign() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    let mut body: serde_json::Value =
        serde_json::from_str(&login_body("deploy", HOST).0).expect("login");
    let last = body["binds"][0].clone();
    let hop = binding(HOP, b"hop", true);
    let mut forged = hop.clone();
    forged["signature"] = last["signature"].clone();
    let mut extra = hop.clone();
    extra["extra"] = json!(true);
    let mut long: Vec<_> = (0..ssh::MAX_BINDS)
        .map(|i| binding(HOP, &i.to_be_bytes(), true))
        .collect();
    long.push(last.clone());
    let mut repeated = last.clone();
    repeated["forwarding"] = json!(true);
    for (chain, code) in [
        (
            json!([binding(OTHER_HOST, b"unknown", true), hop, last]),
            403,
        ),
        (
            json!([hop, binding(BLOCKED_HOP, b"blocked", true), last]),
            403,
        ),
        (json!([forged, last]), 403),
        (json!([binding(HOP, b"hop", false), last]), 400),
        (json!([repeated, last]), 400),
        (json!([hop, hop, last]), 400),
        (json!([extra, last]), 400),
        (json!(long), 400),
    ] {
        body["binds"] = chain;
        let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body.to_string()).await;
        assert_eq!(status(&reply), code);
        assert_eq!(
            decision(&reply),
            if code == 400 { "bad_request" } else { "denied" }
        );
        assert_clean(&fix, "refusal", &reply);
    }
    let audit = audit_text(&fix);
    for host in [OTHER_HOST, BLOCKED_HOP] {
        assert!(audit.lines().any(|line| line.contains("hop_not_allowed")
            && line.contains(&seed(host).public().fingerprint())));
    }
    assert!(audit.contains("host_unverified"));
    assert!(!audit.contains("\"event\":\"ssh_sign\""));
    assert_clean(&fix, "audit", &audit);
}

#[tokio::test]
async fn distinct_repo_refusals_are_audited_but_retries_are_deduplicated() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    for repo in ["example.com/a", "example.com/b", "example.com/a"] {
        let reply = post(
            &fix,
            GIT_SIGN_ROUTE,
            Some(&fix.token),
            &git_body(USER, repo),
        )
        .await;
        assert_eq!(status(&reply), 403);
        assert_clean(&fix, "repo refusal", &reply);
    }
    let audit = audit_text(&fix);
    let denials: Vec<_> = audit
        .lines()
        .filter(|line| line.contains("ssh_deny") && line.contains("repo_not_allowed"))
        .collect();
    assert_eq!(denials.len(), 2);
    assert!(denials[0].contains("example.com/a"));
    assert!(denials[1].contains("example.com/b"));
    assert_clean(&fix, "audit", &audit);
}

#[tokio::test]
async fn a_login_that_needs_approval_names_the_host_key_user_and_hops() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let (body, data) = login_body("deploy", HOST);
    let view = fixture_view(&fix);
    let request = {
        let mut body: serde_json::Value = serde_json::from_str(&body).expect("login");
        // Only the configured label, never the raw hop fields, may be shown.
        body["binds"]
            .as_array_mut()
            .expect("chain")
            .insert(0, binding(HOP, fix.token.as_bytes(), true));
        let body = body.to_string();
        tokio::spawn(async move { post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await })
    };
    let approval = waiting(&fix.console).await;
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(page.contains("deploy"), "{page}");
    assert!(page.contains("build"), "{page}");
    assert!(page.contains("via jump"));
    assert_clean(&fix, "approval page", &page);
    assert!(page.contains(&seed(USER).public().fingerprint()), "{page}");
    assert!(page.contains(&seed(HOST).public().fingerprint()), "{page}");
    let pushes = fix.push.take();
    assert_eq!(pushes.len(), 1);
    assert!(
        pushes[0].body.contains("to sign in to build"),
        "{}",
        pushes[0].body
    );
    assert!(pushes[0].body.contains("as deploy"), "{}", pushes[0].body);
    assert!(pushes[0].body.contains("via jump"));
    fix.console
        .decide_approval(&approval.id, EMAIL, true)
        .expect("approve");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
    let blob = STANDARD
        .decode(body_json(&reply)["signature"].as_str().expect("signature"))
        .expect("base64");
    seed(USER)
        .public()
        .verify(&blob, &data)
        .expect("the signature verifies");
    let audit = audit_text(&fix);
    assert!(audit.contains("\"event\":\"approve\""), "{audit}");
    assert!(audit.contains("\"approved\":true"), "{audit}");
    assert!(
        audit
            .lines()
            .any(|line| line.contains("ssh_sign") && line.contains("\"via\":[\"jump\"]"))
    );
    assert_clean(&fix, "signed reply", &reply);

    for path in [
        "/".to_string(),
        "/sessions".to_string(),
        format!("/sessions/{}", fix.id),
        format!("/approvals/{}", approval.id),
        "/session/new".to_string(),
    ] {
        let page = admin_page(&fix.console, &path).await;
        assert_clean(&fix, &path, &page);
    }
    for push in pushes {
        assert_clean(&fix, "a push", &push.body);
    }
    assert_clean(&fix, "the audit log", &audit);
}

/// A second handle on the same running console, for a spawned request.
fn fixture_view(fix: &Fixture) -> Fixture {
    Fixture {
        console: Arc::clone(&fix.console),
        proxy: fix.proxy,
        token: fix.token.clone(),
        id: fix.id.clone(),
        state: fix.state.clone(),
        creds: fix.creds.clone(),
        config_path: fix.config_path.clone(),
        json: fix.json.clone(),
        push: Arc::clone(&fix.push),
        key_text: fix.key_text.clone(),
        store_text: fix.store_text.clone(),
    }
}

#[tokio::test]
async fn a_denied_or_unanswered_git_signature_signs_nothing() {
    let fix = fixture("approval", Duration::from_millis(400), STORE_KEY).await;
    let body = git_body(USER, "example.com/team/project");

    let view = fixture_view(&fix);
    let denied = {
        let body = body.clone();
        tokio::spawn(async move { post(&view, GIT_SIGN_ROUTE, Some(&view.token), &body).await })
    };
    let approval = waiting(&fix.console).await;
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(page.contains("example.com/team/project"), "{page}");
    assert!(page.contains("Fix the build"), "{page}");
    assert!(page.contains("requester"), "{page}");
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let denied = denied.await.expect("join");
    assert_eq!(status(&denied), 403, "{denied}");
    assert_eq!(decision(&denied), "approval_denied");

    let timed_out = post(&fix, GIT_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&timed_out), 403, "{timed_out}");
    assert_eq!(decision(&timed_out), "approval_timeout");
    let audit = audit_text(&fix);
    assert!(!audit.contains("\"event\":\"ssh_sign\""), "{audit}");
    assert!(audit.contains("\"event\":\"deny\""), "{audit}");
}

#[tokio::test]
async fn a_session_that_ends_while_a_login_waits_signs_nothing() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let only_stored = Picked {
        services: Vec::new(),
        ssh_keys: vec!["stored".into()],
    };
    fix.console
        .set_ssh_keys(&fix.id, EMAIL, &only_stored.ssh_keys)
        .expect("narrow");
    assert!(
        fix.console
            .decide_approval(&approval.id, EMAIL, true)
            .is_err()
    );
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 403, "{reply}");
    let audit = audit_text(&fix);
    assert!(!audit.contains("\"event\":\"ssh_sign\""), "{audit}");
    assert!(audit.contains("ssh_keys_changed"), "{audit}");
}

#[tokio::test]
async fn ending_a_session_or_removing_the_key_during_fetch_prevents_signing() {
    for reason in ["session_ended", "key_not_in_session"] {
        let gate = Arc::new(FetchGate::default());
        let wait = Duration::from_secs(3);
        let fix = fixture_with_gate("always", wait, STORE_KEY, Some(gate.clone())).await;
        let view = fixture_view(&fix);
        let request = tokio::spawn(async move {
            post(
                &view,
                GIT_SIGN_ROUTE,
                Some(&view.token),
                &git_body(STORE_KEY, "example.com/team/app"),
            )
            .await
        });
        tokio::time::timeout(wait, gate.started.notified())
            .await
            .expect("fetch started");
        if reason == "session_ended" {
            fix.console.stop_session(&fix.id, EMAIL).expect("end");
        } else {
            let picked = Picked {
                services: vec![],
                ssh_keys: vec!["deploy".into()],
            };
            fix.console
                .set_ssh_keys(&fix.id, EMAIL, &picked.ssh_keys)
                .expect("remove");
        }
        gate.resume.notify_one();
        let reply = request.await.expect("join");
        assert_eq!(status(&reply), 403);
        assert_eq!(decision(&reply), "denied");
        assert!(!reply.contains("BEGIN SSH SIGNATURE"));
        let audit = audit_text(&fix);
        assert!(audit.lines().any(|line| line.contains("ssh_deny")
            && line.contains(reason)
            && line.contains(GIT_SIGN_ROUTE)));
        assert!(!audit.contains("\"event\":\"ssh_sign\""));
        assert_clean(&fix, "refusal", &reply);
        assert_clean(&fix, "audit", &audit);
    }
}

#[tokio::test]
async fn a_store_key_that_does_not_match_fails_without_showing_it() {
    // The store holds a key, but not the one the trust file names.
    let fix = fixture("always", Duration::from_secs(3), 77).await;
    let reply = post(
        &fix,
        GIT_SIGN_ROUTE,
        Some(&fix.token),
        &git_body(STORE_KEY, "example.com/a/b"),
    )
    .await;
    assert_eq!(status(&reply), 502, "{reply}");
    assert_eq!(decision(&reply), "credential_unavailable");
    let audit = audit_text(&fix);
    assert!(
        audit.contains("\"event\":\"credential_unavailable\""),
        "{audit}"
    );
    assert!(audit.contains("not the one public_key names"), "{audit}");
    assert!(!audit.contains("\"event\":\"ssh_sign\""), "{audit}");
    let mut leaked = secrets(&fix);
    leaked.push(STANDARD.encode([77u8; 32]));
    for secret in leaked {
        assert!(!audit.contains(&secret));
        assert!(!reply.contains(&secret));
    }
}

#[tokio::test]
async fn sessions_keep_their_keys_and_older_files_still_load() {
    use super::sessions::SessionStore;

    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    let file = fix.state.join(super::sessions::SESSION_FILE);
    let stored = std::fs::read_to_string(&file).expect("sessions file");
    assert_clean(&fix, "sessions", &stored);
    let mut doc: serde_json::Value = serde_json::from_str(&stored).expect("json");
    assert_eq!(doc["sessions"][0]["ssh_keys"], json!(["deploy", "stored"]));
    let config = fix.console.config();

    // A file from before SSH keys has no ssh_keys field at all.
    let dir = temp_dir("boopie-ssh-older");
    let write = |doc: &serde_json::Value| {
        std::fs::write(
            dir.join(super::sessions::SESSION_FILE),
            serde_json::to_vec(doc).expect("encode"),
        )
        .expect("write");
    };
    doc["sessions"][0]
        .as_object_mut()
        .expect("session")
        .remove("ssh_keys");
    write(&doc);
    let store = SessionStore::load(&dir).expect("older file loads");
    assert!(store.list()[0].ssh_keys.is_empty());
    doc["sessions"][0]["ssh_keys"] = json!(["missing"]);
    write(&doc);
    let mut store = SessionStore::load(&dir).expect("loads");
    store.reconcile(&config, None).expect("reconcile");
    assert!(store.list()[0].ssh_keys.is_empty());
    doc["sessions"][0]["ssh_keys"] = json!(["stored"]);
    write(&doc);
    let store = SessionStore::load(&dir).expect("loads");
    assert_eq!(store.list()[0].ssh_keys, vec!["stored".to_string()]);

    let pick = |keys: &[&str]| Picked {
        services: Vec::new(),
        ssh_keys: keys.iter().map(|k| k.to_string()).collect(),
    };
    assert!(
        fix.console
            .create_session_with("agent", EMAIL, "lab", &pick(&["missing"]), 1)
            .is_err()
    );
    assert!(
        fix.console
            .create_session_with("agent", EMAIL, "lab", &pick(&[]), 1)
            .is_err()
    );
    assert!(
        fix.console
            .set_ssh_keys(&fix.id, EMAIL, &pick(&["missing"]).ssh_keys)
            .is_err()
    );
    fix.console
        .set_ssh_keys(&fix.id, EMAIL, &pick(&["stored"]).ssh_keys)
        .expect("narrow");
    let view = fix.console.session(&fix.id).expect("view");
    assert_eq!(view.ssh_keys, vec!["stored".to_string()]);
}

#[tokio::test]
async fn the_kill_switch_refuses_always_and_just_approved_signatures() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    let (body, _) = login_body("deploy", HOST);
    fix.console
        .kill_switch(crate::admin_api::SwitchAction::On, None, EMAIL)
        .await
        .expect("pause");
    let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&reply), 403, "{reply}");
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn remember_is_refused_and_a_window_covers_one_target() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    assert!(
        fix.console
            .approve(&approval.id, EMAIL, super::ApproveMode::Remember)
            .is_err()
    );
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(page.contains("Approve for N minutes"), "{page}");
    assert!(!page.contains("Approve and remember"), "{page}");
    fix.console
        .approve(
            &approval.id,
            EMAIL,
            super::ApproveMode::Window { minutes: 5 },
        )
        .expect("window");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
    let (body, data) = login_body("deploy", HOST);
    let again = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&again), 200, "{again}");
    let blob = STANDARD
        .decode(body_json(&again)["signature"].as_str().expect("signature"))
        .expect("base64");
    seed(USER).public().verify(&blob, &data).expect("verify");
    let windows = fix.console.ssh_windows();
    assert_eq!(windows.len(), 1);
    fix.console
        .revoke_ssh_window(&fix.id, &windows[0].key, &windows[0].target, EMAIL)
        .expect("revoke window");
    let view = fixture_view(&fix);
    let waiting_login = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let denied = waiting_login.await.expect("join");
    assert_eq!(status(&denied), 403, "{denied}");
}

#[tokio::test]
async fn revoking_always_makes_the_next_signature_ask() {
    let fix = fixture("always", Duration::from_secs(5), STORE_KEY).await;
    let (body, _) = login_body("deploy", HOST);
    let first = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&first), 200, "{first}");
    let listed = fix.console.always_listed();
    assert!(
        listed
            .iter()
            .any(|item| item.kind == "ssh_host" && item.target == "build"),
        "{listed:?}"
    );
    fix.console
        .revoke_always("lab", "ssh_host", "deploy", "build", None, EMAIL)
        .expect("revoke");
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    fix.console
        .decide_approval(&approval.id, EMAIL, true)
        .expect("approve");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
}

#[tokio::test]
async fn a_machine_session_cannot_list_or_sign_with_ssh_keys() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    {
        let mut inner = super::lock(&fix.console.inner);
        inner
            .sessions
            .update(&fix.id, |session| {
                session.machine_id = Some("ab".repeat(16));
                Ok(())
            })
            .expect("bind machine");
    }
    let report = fix
        .console
        .session_report(&fix.token, crate::agent_api::SESSION_ROUTE);
    assert!(report.as_ref().map(|r| r.ssh_keys.is_empty()).unwrap_or(true));
    let (body, _) = login_body("deploy", HOST);
    let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&reply), 403, "{reply}");
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn a_git_approval_page_says_the_repo_is_the_requesters_claim() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        post(
            &view,
            GIT_SIGN_ROUTE,
            Some(&view.token),
            &git_body(USER, "example.com/team/project"),
        )
        .await
    });
    let approval = waiting(&fix.console).await;
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(
        page.contains("The repository name is the requester's claim"),
        "{page}"
    );
    assert!(!page.contains("Approve and remember"), "{page}");
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let _ = request.await;
}

fn lab_json(permission: &str) -> String {
    format!(
        r#"{{"vaults":[{{"name":"lab","ssh_keys":[
            {{"name":"deploy","value_file":"deploy.key","public_key":"{user}",
              "hosts":[{{"name":"build","host_key":"{host}","users":["deploy"],"permission":"{permission}"}},
                       {{"name":"jump","host_key":"{hop}","users":["other"],"permission":"always"}},
                       {{"name":"blocked","host_key":"{blocked}","permission":"never"}}],
              "repos":[{{"repo":"example.com/team/*","permission":"{permission}"}}]}},
            {{"name":"stored","secret":"store_key","public_key":"{stored}",
              "repos":[{{"repo":"*","permission":"always"}}]}},
            {{"name":"unpicked","value_file":"unpicked.key","public_key":"{unpicked}",
              "repos":[{{"repo":"*","permission":"always"}}]}}
        ]}}]}}"#,
        user = seed(USER).public().line(""),
        host = seed(HOST).public().line(""),
        hop = seed(HOP).public().line(""),
        blocked = seed(BLOCKED_HOP).public().line(""),
        stored = seed(STORE_KEY).public().line(""),
        unpicked = seed(UNPICKED).public().line(""),
    )
}

#[tokio::test]
async fn a_process_bound_session_cannot_list_or_sign_with_ssh_keys() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    {
        let mut inner = super::lock(&fix.console.inner);
        inner
            .sessions
            .update(&fix.id, |session| {
                session.process_bound = true;
                Ok(())
            })
            .expect("bind process");
    }
    let report = fix
        .console
        .session_report(&fix.token, crate::agent_api::SESSION_ROUTE);
    assert!(report.as_ref().map(|r| r.ssh_keys.is_empty()).unwrap_or(true));
    let (body, _) = login_body("deploy", HOST);
    let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_ne!(status(&reply), 200, "{reply}");
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn set_services_leaves_ssh_keys_and_a_template_adds_none() {
    let mut doc: serde_json::Value = serde_json::from_str(&lab_json("approval")).expect("json");
    doc["vaults"][0]["services"] = json!([{
        "name": "up",
        "host": "api.example.com",
        "scheme": "https",
        "credential": {"header": "authorization", "value_file": "up.token"},
        "permission": "approval"
    }]);
    doc["vaults"][0]["session_templates"] = json!([{
        "name": "review",
        "services": ["up"],
        "hours": 1
    }]);
    let fix = fixture_json(doc.to_string(), Duration::from_secs(3)).await;
    fix.console
        .set_services(&fix.id, EMAIL, &["up".into()])
        .expect("add service");
    let view = fix.console.session(&fix.id).expect("view");
    assert_eq!(view.ssh_keys, vec!["deploy".to_string(), "stored".to_string()]);
    fix.console
        .set_services(&fix.id, EMAIL, &[])
        .expect("drop services");
    let view = fix.console.session(&fix.id).expect("view");
    assert_eq!(view.ssh_keys, vec!["deploy".to_string(), "stored".to_string()]);
    let revision = super::lock(&fix.console.inner).trust_revision;
    let created = fix
        .console
        .create_template_session(EMAIL, "lab", "review", revision)
        .expect("template");
    let templated = fix.console.session(&created).expect("template session");
    assert!(templated.ssh_keys.is_empty());
}

#[tokio::test]
async fn removing_a_host_on_reload_cancels_a_waiting_signature() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let mut doc: serde_json::Value = serde_json::from_str(&fix.json).expect("json");
    doc["vaults"][0]["ssh_keys"][0]["hosts"]
        .as_array_mut()
        .expect("hosts")
        .retain(|host| host["name"] != "build");
    std::fs::write(&fix.config_path, doc.to_string()).expect("write");
    fix.console.reload(EMAIL).expect("reload");
    assert!(
        fix.console
            .decide_approval(&approval.id, EMAIL, true)
            .is_err()
    );
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 403, "{reply}");
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn break_glass_turns_standing_always_into_approval() {
    let state = temp_dir("boopie-ssh-state");
    let creds = temp_dir("boopie-ssh-creds");
    let key_text = seed(USER).to_openssh("deploy@example.com");
    write_private(&creds.join("deploy.key"), key_text.as_bytes());
    write_private(
        &creds.join("unpicked.key"),
        seed(UNPICKED).to_openssh("").as_bytes(),
    );
    write_private(
        &creds.join("break_glass_seed"),
        b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
    );
    write_private(
        &state.join("break-glass.json"),
        br#"{"used_step":0,"attempts":[]}"#,
    );
    let store_text = seed(STORE_KEY).to_openssh("");
    let fix = finish_fixture(
        lab_json("always"),
        Duration::from_secs(5),
        store_text,
        key_text,
        state,
        creds,
        None,
        true,
        None,
    )
    .await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let listed = super::admin_socket::dispatch(
        &fix.console,
        crate::admin_api::Request::ApprovalsList,
        "uid:0",
    )
    .await;
    let text = format!("{listed:?}");
    assert!(text.contains("break-glass"), "{text}");
    assert!(!text.contains("remember"), "{text}");
    let refused = super::admin_socket::dispatch(
        &fix.console,
        crate::admin_api::Request::ApprovalApprove {
            id: approval.id.clone(),
            minutes: None,
            remember: false,
        },
        "uid:0",
    )
    .await;
    assert!(!refused.ok, "{refused:?}");
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let _ = request.await;
}

#[tokio::test]
async fn two_person_and_a_vault_service_requirement_apply_to_ssh() {
    let mut doc: serde_json::Value = serde_json::from_str(&lab_json("approval")).expect("json");
    doc["vaults"][0]["approvers"] = json!([EMAIL, "b@example.com"]);
    doc["vaults"][0]["ssh_keys"][0]["hosts"][0]["two_person"] = json!(true);
    let fix = fixture_json(doc.to_string(), Duration::from_secs(5)).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(!page.contains("Approve for N minutes"), "{page}");
    assert!(!page.contains("Approve and remember"), "{page}");
    fix.console
        .approve(&approval.id, EMAIL, super::ApproveMode::Once)
        .expect("first");
    assert!(
        fix.console
            .approvals_for(EMAIL)
            .iter()
            .any(|a| a.id == approval.id)
    );
    fix.console
        .approve(&approval.id, "b@example.com", super::ApproveMode::Once)
        .expect("second");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");

    let mut doc: serde_json::Value = serde_json::from_str(&lab_json("approval")).expect("json");
    doc["vaults"][0]["approvers"] = json!([EMAIL, "b@example.com"]);
    doc["vaults"][0]["services"] = json!([{
        "name": "up",
        "host": "api.example.com",
        "scheme": "https",
        "credential": {"header": "authorization", "value_file": "up.token"},
        "permission": "approval",
        "two_person": true
    }]);
    let fix = fixture_json(doc.to_string(), Duration::from_secs(5)).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    fix.console
        .approve(&approval.id, EMAIL, super::ApproveMode::Once)
        .expect("first");
    assert!(
        fix.console
            .approve(&approval.id, EMAIL, super::ApproveMode::Once)
            .is_err()
    );
    fix.console
        .approve(&approval.id, "b@example.com", super::ApproveMode::Once)
        .expect("second");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
}

#[tokio::test]
async fn a_passkey_host_cannot_be_approved_without_a_passkey() {
    let mut doc: serde_json::Value = serde_json::from_str(&lab_json("approval")).expect("json");
    doc["vaults"][0]["ssh_keys"][0]["hosts"][0]["step_up"] = json!(true);
    let fix = fixture_json(doc.to_string(), Duration::from_secs(5)).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(!page.contains("Approve once"), "{page}");
    assert!(
        fix.console
            .approve(&approval.id, EMAIL, super::ApproveMode::Once)
            .is_err()
    );
    let listed = super::admin_socket::dispatch(
        &fix.console,
        crate::admin_api::Request::ApprovalsList,
        "uid:0",
    )
    .await;
    let text = format!("{listed:?}");
    assert!(!text.contains("remember"), "{text}");
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let _ = request.await;
}

#[tokio::test]
async fn a_protected_push_hides_ssh_details() {
    let mut doc: serde_json::Value = serde_json::from_str(&lab_json("approval")).expect("json");
    doc["vaults"][0]["approvers"] = json!([EMAIL]);
    let fix = fixture_json(doc.to_string(), Duration::from_secs(5)).await;
    let _ = fix.push.take();
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let pushes = fix.push.take();
    assert!(!pushes.is_empty());
    for push in &pushes {
        assert!(!push.body.contains("build"), "{}", push.body);
        assert!(!push.body.contains("deploy"), "{}", push.body);
        assert!(
            push.body.contains("Open the approval page"),
            "{}",
            push.body
        );
    }
    let page = admin_page(&fix.console, &format!("/approvals/{}", approval.id)).await;
    assert!(page.contains("build"), "{page}");
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let _ = request.await;
}

#[tokio::test]
async fn quiet_hours_refuse_an_ssh_approval() {
    let state = temp_dir("boopie-ssh-state");
    let creds = temp_dir("boopie-ssh-creds");
    let key_text = seed(USER).to_openssh("deploy@example.com");
    write_private(&creds.join("deploy.key"), key_text.as_bytes());
    write_private(
        &creds.join("unpicked.key"),
        seed(UNPICKED).to_openssh("").as_bytes(),
    );
    let store_text = seed(STORE_KEY).to_openssh("");
    let backup = Arc::new(Recorder::default());
    let schedule = crate::schedule::Schedule::test(
        r#"{"quiet":{"start":"00:00","end":"00:01","action":"deny"}}"#,
        30,
        backup,
    );
    let fix = finish_fixture(
        lab_json("approval"),
        Duration::from_secs(3),
        store_text,
        key_text,
        state,
        creds,
        None,
        false,
        Some(schedule),
    )
    .await;
    let (body, _) = login_body("deploy", HOST);
    let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&reply), 403, "{reply}");
    assert!(fix.console.approvals().is_empty());
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn a_failed_sign_audit_does_not_return_the_signature() {
    let fix = fixture("always", Duration::from_secs(3), STORE_KEY).await;
    fix.console.audit.fail_next_sync();
    let (body, _) = login_body("deploy", HOST);
    let reply = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_ne!(status(&reply), 200, "{reply}");
}

#[tokio::test]
async fn pause_after_approval_still_refuses_the_signature() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let (body, _) = login_body("deploy", HOST);
    let request =
        super::ssh::SshRequest::login_from_json(body.as_bytes()).expect("login");
    let super::ssh::SshStart::Hold(hold, job) = fix.console.start_ssh(
        &fix.token,
        false,
        SSH_SIGN_ROUTE,
        request,
    ) else {
        panic!("held");
    };
    fix.console
        .decide_approval(&hold.approval_id, EMAIL, true)
        .expect("approve");
    let proof = hold.rx.await.expect("proof").expect("approved");
    fix.console
        .kill_switch(crate::admin_api::SwitchAction::On, None, EMAIL)
        .await
        .expect("pause");
    assert!(
        fix.console
            .ssh_signature(&job, true, SSH_SIGN_ROUTE, Some(&proof))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_operator_socket_approves_ssh_once_and_does_not_offer_remember() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let listed = super::admin_socket::dispatch(
        &fix.console,
        crate::admin_api::Request::ApprovalsList,
        "uid:0",
    )
    .await;
    let text = format!("{listed:?}");
    assert!(text.contains("once"), "{text}");
    assert!(text.contains("window"), "{text}");
    assert!(!text.contains("remember"), "{text}");
    let approved = super::admin_socket::dispatch(
        &fix.console,
        crate::admin_api::Request::ApprovalApprove {
            id: approval.id.clone(),
            minutes: None,
            remember: false,
        },
        "uid:0",
    )
    .await;
    assert!(approved.ok, "{approved:?}");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
    let remember = {
        let view = fixture_view(&fix);
        tokio::spawn(async move {
            let (body, _) = login_body("deploy", HOST);
            post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
        })
    };
    let approval = waiting(&fix.console).await;
    let refused = super::admin_socket::dispatch(
        &fix.console,
        crate::admin_api::Request::ApprovalApprove {
            id: approval.id.clone(),
            minutes: None,
            remember: true,
        },
        "uid:0",
    )
    .await;
    assert!(!refused.ok, "{refused:?}");
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let _ = remember.await;
}

#[tokio::test]
async fn revoke_always_survives_restart() {
    let state = temp_dir("boopie-ssh-state");
    let creds = temp_dir("boopie-ssh-creds");
    let key_text = seed(USER).to_openssh("deploy@example.com");
    write_private(&creds.join("deploy.key"), key_text.as_bytes());
    write_private(
        &creds.join("unpicked.key"),
        seed(UNPICKED).to_openssh("").as_bytes(),
    );
    let json = lab_json("always");
    let config = TrustConfig::parse(json.as_bytes()).expect("config");
    let config_path = temp_dir("boopie-ssh-config").join("trust.json");
    std::fs::write(&config_path, json.as_bytes()).expect("config file");
    let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
    opts.config_path = Some(config_path.clone());
    opts.secret_store = Some(Arc::new(Store {
        text: seed(STORE_KEY).to_openssh(""),
        gate: None,
    }));
    let console = Console::open(config, &state, &creds, opts).expect("console");
    console
        .revoke_always("lab", "ssh_host", "deploy", "build", None, EMAIL)
        .expect("revoke");
    assert!(state.join("always-revokes.json").exists());
    drop(console);
    let config = TrustConfig::parse(json.as_bytes()).expect("config");
    let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
    opts.config_path = Some(config_path);
    opts.secret_store = Some(Arc::new(Store {
        text: seed(STORE_KEY).to_openssh(""),
        gate: None,
    }));
    let console = Console::open(config, &state, &creds, opts).expect("reopen");
    let listed = console.always_listed();
    assert!(
        !listed
            .iter()
            .any(|item| item.kind == "ssh_host" && item.target == "build"),
        "{listed:?}"
    );
}

#[tokio::test]
async fn changing_approvers_cancels_a_waiting_signature() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    let mut doc: serde_json::Value = serde_json::from_str(&fix.json).expect("json");
    doc["vaults"][0]["approvers"] = json!([EMAIL]);
    std::fs::write(&fix.config_path, doc.to_string()).expect("write");
    fix.console.reload(EMAIL).expect("reload");
    assert!(
        fix.console
            .decide_approval(&approval.id, EMAIL, true)
            .is_err()
    );
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 403, "{reply}");
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn revoking_always_during_fetch_prevents_signing() {
    let gate = Arc::new(FetchGate::default());
    let wait = Duration::from_secs(3);
    let fix = fixture_with_gate("always", wait, STORE_KEY, Some(gate.clone())).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        post(
            &view,
            GIT_SIGN_ROUTE,
            Some(&view.token),
            &git_body(STORE_KEY, "example.com/team/app"),
        )
        .await
    });
    tokio::time::timeout(wait, gate.started.notified())
        .await
        .expect("fetch started");
    fix.console
        .revoke_always("lab", "ssh_repo", "stored", "*", None, EMAIL)
        .expect("revoke");
    gate.resume.notify_one();
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 403, "{reply}");
    assert!(!reply.contains("BEGIN SSH SIGNATURE"));
    assert!(!audit_text(&fix).contains("\"event\":\"ssh_sign\""));
}

#[tokio::test]
async fn a_full_ssh_queue_refuses_another_signature() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let mut waiting_logins = Vec::new();
    for n in 1..=super::MAX_PENDING_PER_SESSION {
        let view = fixture_view(&fix);
        waiting_logins.push(tokio::spawn(async move {
            let (body, _) = login_body("deploy", HOST);
            post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
        }));
        for _ in 0..200 {
            if fix.console.approvals_for(EMAIL).len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(fix.console.approvals_for(EMAIL).len(), n);
    }
    let (body, _) = login_body("deploy", HOST);
    let refused = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&refused), 503, "{refused}");
    assert!(refused.contains("too many approvals"), "{refused}");
    for approval in fix.console.approvals_for(EMAIL) {
        let _ = fix.console.decide_approval(&approval.id, EMAIL, false);
    }
    for request in waiting_logins {
        let _ = request.await;
    }
}

#[tokio::test]
async fn a_window_does_not_bypass_pause_or_a_passkey() {
    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    fix.console
        .approve(
            &approval.id,
            EMAIL,
            super::ApproveMode::Window { minutes: 5 },
        )
        .expect("window");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
    assert_eq!(fix.console.ssh_windows().len(), 1);
    let page = admin_page(&fix.console, "/").await;
    assert!(page.contains("deploy"), "{page}");
    fix.console
        .kill_switch(crate::admin_api::SwitchAction::On, None, EMAIL)
        .await
        .expect("pause");
    let (body, _) = login_body("deploy", HOST);
    let paused = post(&fix, SSH_SIGN_ROUTE, Some(&fix.token), &body).await;
    assert_eq!(status(&paused), 403, "{paused}");
    assert!(fix.console.ssh_windows().is_empty());

    let fix = fixture("approval", Duration::from_secs(5), STORE_KEY).await;
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    fix.console
        .approve(
            &approval.id,
            EMAIL,
            super::ApproveMode::Window { minutes: 5 },
        )
        .expect("window");
    let reply = request.await.expect("join");
    assert_eq!(status(&reply), 200, "{reply}");
    let mut doc: serde_json::Value = serde_json::from_str(&fix.json).expect("json");
    doc["vaults"][0]["ssh_keys"][0]["hosts"][0]["step_up"] = json!(true);
    std::fs::write(&fix.config_path, doc.to_string()).expect("write");
    fix.console.reload(EMAIL).expect("reload");
    let view = fixture_view(&fix);
    let request = tokio::spawn(async move {
        let (body, _) = login_body("deploy", HOST);
        post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
    });
    let approval = waiting(&fix.console).await;
    assert!(
        fix.console
            .approve(&approval.id, EMAIL, super::ApproveMode::Once)
            .is_err()
    );
    fix.console
        .decide_approval(&approval.id, EMAIL, false)
        .expect("deny");
    let denied = request.await.expect("join");
    assert_eq!(status(&denied), 403, "{denied}");
}

#[tokio::test]
async fn the_socket_and_emergency_codes_refuse_protected_ssh() {
    for kind in ["passkey", "two_person", "restricted"] {
        let mut doc: serde_json::Value = serde_json::from_str(&lab_json("approval")).expect("json");
        match kind {
            "passkey" => doc["vaults"][0]["ssh_keys"][0]["hosts"][0]["step_up"] = json!(true),
            "two_person" => {
                doc["vaults"][0]["approvers"] = json!([EMAIL, "b@example.com"]);
                doc["vaults"][0]["ssh_keys"][0]["hosts"][0]["two_person"] = json!(true);
            }
            _ => doc["vaults"][0]["approvers"] = json!([EMAIL]),
        }
        let state = temp_dir("boopie-ssh-state");
        let creds = temp_dir("boopie-ssh-creds");
        let key_text = seed(USER).to_openssh("deploy@example.com");
        write_private(&creds.join("deploy.key"), key_text.as_bytes());
        write_private(
            &creds.join("unpicked.key"),
            seed(UNPICKED).to_openssh("").as_bytes(),
        );
        write_private(
            &creds.join("break_glass_seed"),
            b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
        );
        write_private(
            &state.join("break-glass.json"),
            br#"{"used_step":0,"attempts":[]}"#,
        );
        let store_text = seed(STORE_KEY).to_openssh("");
        let fix = finish_fixture(
            doc.to_string(),
            Duration::from_secs(5),
            store_text,
            key_text,
            state,
            creds,
            None,
            true,
            None,
        )
        .await;
        let view = fixture_view(&fix);
        let request = tokio::spawn(async move {
            let (body, _) = login_body("deploy", HOST);
            post(&view, SSH_SIGN_ROUTE, Some(&view.token), &body).await
        });
        let approval = waiting(&fix.console).await;
        let listed = super::admin_socket::dispatch(
            &fix.console,
            crate::admin_api::Request::ApprovalsList,
            "uid:0",
        )
        .await;
        let text = format!("{listed:?}");
        assert!(!text.contains(&approval.id), "{kind}: {text}");
        let approved = super::admin_socket::dispatch(
            &fix.console,
            crate::admin_api::Request::ApprovalApprove {
                id: approval.id.clone(),
                minutes: None,
                remember: false,
            },
            "uid:0",
        )
        .await;
        assert!(!approved.ok, "{kind}: {approved:?}");
        let coded = super::admin_socket::dispatch(
            &fix.console,
            crate::admin_api::Request::ApprovalBreakGlass {
                id: approval.id.clone(),
                code: crate::admin_api::ApprovalCode(Zeroizing::new("46119246".into())),
            },
            "uid:0",
        )
        .await;
        assert!(!coded.ok, "{kind}: {coded:?}");
        fix.console
            .decide_approval(&approval.id, EMAIL, false)
            .expect("deny");
        let _ = request.await;
    }
}
