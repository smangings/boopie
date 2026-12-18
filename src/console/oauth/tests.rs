use std::collections::VecDeque;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boopie_console_server::server::body::{BoxBody, RequestBody};
use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use super::*;
use crate::console::{Console, OpenOpts, TrustConfig, router, serve_proxy};
use crate::gate::APPROVER_HEADER;
use crate::push::{Notifier, Recorder};
use crate::sealed::{KEY_FILE, SealKey};
use crate::testutil::temp_dir;

const ORIGIN: &str = "https://boopie.example.com";
const EMAIL: &str = "approver@example.com";
const OTHER: &str = "someone-else@example.com";
const CLIENT_ID: &str = "boopie-test";
const CLIENT_SECRET: &str = "client-secret-value";
const CODE: &str = "consent-code-value";
const ACCESS_1: &str = "access-token-one";
const ACCESS_2: &str = "access-token-two";
const ACCESS_3: &str = "access-token-three";
const REFRESH_1: &str = "refresh-token-one";
const REFRESH_2: &str = "refresh-token-two";

// ---- unit ----

fn parsed(status: u16, body: &str) -> Result<Tokens, TokenError> {
    parse_token_response(status, body.as_bytes())
}

#[test]
fn a_token_response_is_read_strictly() {
    let tokens = parsed(
        200,
        r#"{"access_token":"a1","token_type":"Bearer","expires_in":3600,"refresh_token":"r1","scope":"a b","id_token":"ignored"}"#,
    )
    .expect("tokens");
    assert_eq!(tokens.access_token.as_str(), "a1");
    assert_eq!(
        tokens.refresh_token.as_ref().map(|t| t.as_str()),
        Some("r1")
    );
    assert_eq!(tokens.lifetime, 3600);
    assert_eq!(tokens.scope.as_deref(), Some("a b"));

    let lenient = parsed(
        200,
        r#"{"access_token":"a1","token_type":"bearer","expires_in":"90"}"#,
    )
    .expect("a string lifetime and lowercase bearer");
    assert_eq!(lenient.lifetime, 90);
    assert!(lenient.refresh_token.is_none());
    let unsaid = parsed(200, r#"{"access_token":"a1"}"#).expect("no lifetime");
    assert_eq!(unsaid.lifetime, DEFAULT_LIFETIME);
    let long = parsed(200, r#"{"access_token":"a1","expires_in":99999999}"#).expect("long");
    assert_eq!(long.lifetime, MAX_LIFETIME);

    let cases = [
        (
            400,
            r#"{"error":"invalid_grant","error_description":"r1 is gone"}"#,
            TokenError::Refused("invalid_grant".into()),
        ),
        (
            200,
            r#"{"error":"bad_verification_code"}"#,
            TokenError::Refused("bad_verification_code".into()),
        ),
        (
            400,
            r#"{"error":"Not A Code <b>"}"#,
            TokenError::Refused("unknown".into()),
        ),
        (401, "nope", TokenError::Failed("refused")),
        (502, "<html>", TokenError::Failed("server_error")),
        (
            500,
            r#"{"access_token":"a1"}"#,
            TokenError::Failed("server_error"),
        ),
        (200, "not json", TokenError::Failed("not_json")),
        (
            200,
            r#"{"token_type":"bearer"}"#,
            TokenError::Failed("no_access_token"),
        ),
        (
            200,
            r#"{"access_token":"has space"}"#,
            TokenError::Failed("bad_token"),
        ),
        (
            200,
            r#"{"access_token":""}"#,
            TokenError::Failed("bad_token"),
        ),
        (
            200,
            r#"{"access_token":"a1","refresh_token":"bad\nline"}"#,
            TokenError::Failed("bad_token"),
        ),
        (
            200,
            r#"{"access_token":"a1","token_type":"mac"}"#,
            TokenError::Failed("not_bearer"),
        ),
    ];
    for (status, body, want) in cases {
        let got = parsed(status, body).err().expect(body);
        assert_eq!(got, want, "{status} {body}");
        assert!(!got.code().contains("r1"), "{body}");
    }
    let huge = format!(r#"{{"access_token":"{}"}}"#, "a".repeat(MAX_TOKEN + 1));
    assert_eq!(
        parsed(200, &huge).err(),
        Some(TokenError::Failed("bad_token"))
    );
}

#[test]
fn basic_client_auth_form_encodes_the_id_and_secret() {
    let value = basic_auth("app:one", "s p&ce").expect("header");
    assert!(value.is_sensitive());
    let text = value.to_str().expect("ascii");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text.trim_start_matches("Basic "))
        .expect("base64");
    assert_eq!(decoded, b"app%3Aone:s%20p%26ce");
    let mut form = String::new();
    form_pair(
        &mut form,
        "redirect_uri",
        "https://boopie.example.com/oauth/mailbox/callback",
    );
    form_pair(&mut form, "code", "a+b/c");
    assert_eq!(
        form,
        "redirect_uri=https%3A%2F%2Fboopie.example.com%2Foauth%2Fmailbox%2Fcallback&code=a%2Bb%2Fc"
    );
    assert_eq!(clean_code("access_denied"), "access_denied");
    assert_eq!(clean_code("Access Denied"), "unknown");
    assert_eq!(clean_code(""), "unknown");
    assert_eq!(clean_code("reflected_secret"), "unknown");
}

// ---- a fake provider and upstream ----

struct Seen {
    request_line: String,
    authorization: String,
    content_type: String,
    body: String,
}

#[derive(Clone)]
struct Provider {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    received: Arc<tokio::sync::Notify>,
    replies: Arc<Mutex<VecDeque<(u16, String)>>>,
}

impl Provider {
    fn reply(&self, status: u16, body: &str) {
        self.replies
            .lock()
            .expect("replies")
            .push_back((status, body.to_string()));
    }

    fn calls(&self) -> usize {
        self.seen.lock().expect("seen").len()
    }

    fn last_body(&self) -> String {
        self.seen
            .lock()
            .expect("seen")
            .last()
            .map(|seen| seen.body.clone())
            .unwrap_or_default()
    }
}

async fn read_request(sock: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = sock.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return (String::from_utf8_lossy(&buf).into_owned(), Vec::new());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let length = header_value(&head, "content-length")
        .parse::<usize>()
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let n = sock.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    (head, body)
}

fn header_value(head: &str, name: &str) -> String {
    head.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default()
}

async fn provider() -> Provider {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("provider");
    let provider = Provider {
        port: listener.local_addr().expect("addr").port(),
        seen: Arc::new(Mutex::new(Vec::new())),
        received: Arc::default(),
        replies: Arc::new(Mutex::new(VecDeque::new())),
    };
    let served = provider.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let served = served.clone();
            tokio::spawn(async move {
                let (head, body) = read_request(&mut sock).await;
                served.seen.lock().expect("seen").push(Seen {
                    request_line: head.lines().next().unwrap_or_default().to_owned(),
                    authorization: header_value(&head, "authorization"),
                    content_type: header_value(&head, "content-type"),
                    body: String::from_utf8_lossy(&body).into_owned(),
                });
                let (status, reply) = served
                    .replies
                    .lock()
                    .expect("replies")
                    .pop_front()
                    .unwrap_or((500, "{}".into()));
                served.received.notify_waiters();
                // Slow enough that concurrent forwards queue up behind it.
                tokio::time::sleep(Duration::from_millis(150)).await;
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    provider
}

async fn upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (head, _) = read_request(&mut sock).await;
                let target = head
                    .lines()
                    .next()
                    .and_then(|line| line.split(' ').nth(1))
                    .unwrap_or("")
                    .to_string();
                let auth = header_value(&head, "authorization");
                let matched = [ACCESS_1, ACCESS_2, ACCESS_3]
                    .iter()
                    .position(|t| auth == format!("Bearer {t}"));
                let mut body = format!("mint={}\n", matched.map_or(0, |i| i + 1));
                let mut location = String::new();
                let status = if target == "/revoked" {
                    "401 Unauthorized"
                } else if target.contains("/echo") {
                    let url = format!("http://{}{target}", header_value(&head, "host"));
                    location = format!("Location: {url}\r\n");
                    body.push_str(&url);
                    "302 Found"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\n{location}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

// ---- the console ----

struct Lab {
    console: Arc<Console>,
    proxy_task: tokio::task::JoinHandle<()>,
    proxy: SocketAddr,
    token: String,
    session: String,
    upstream: u16,
    provider: Provider,
    push: Arc<Recorder>,
    state: PathBuf,
    creds: PathBuf,
}

fn write_private(dir: &Path, name: &str, value: &str) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dir.join(name))
        .expect("file");
    writeln!(file, "{value}").expect("write");
}

fn config_json(token_port: u16, upstream: u16, client_id: &str) -> String {
    format!(
        r#"{{"oauth_apps":[{{"name":"mailbox","api_hosts":["127.0.0.1:{upstream}"],"authorize_url":"https://auth.example.com/authorize","token_url":"http://127.0.0.1:{token_port}/token","client_id":"{client_id}","client_secret":{{"value_file":"mailbox.client-secret"}},"scopes":["mail.read","offline_access"],"authorize_params":{{"access_type":"offline"}}}}],
"vaults":[{{"name":"lab","services":[{{"name":"mail","host":"127.0.0.1:{upstream}","scheme":"http","credential":{{"header":"authorization","prefix":"Bearer ","oauth":"mailbox"}},"permission":"always","tools":[{{"name":"forbidden","methods":["GET"],"path":"/never","permission":"never"}},{{"name":"requests","methods":["GET","POST"],"path":"/*","permission":"always"}}],"rules":[{{"name":"blocked","path":"/blocked","action":"block"}},{{"name":"limited","path":"/limited","action":"rate_limit","max_requests":1,"window_secs":86400}},{{"name":"writes","methods":["POST"],"path":"/*","action":"approval"}}]}}]}}]}}"#
    )
}

fn open_console(state: &Path, creds: &Path, json: &str, push: &Arc<Recorder>) -> Arc<Console> {
    let config = TrustConfig::parse(json.as_bytes()).expect("config");
    open_config(state, creds, config, push)
}

fn open_config(
    state: &Path,
    creds: &Path,
    config: TrustConfig,
    push: &Arc<Recorder>,
) -> Arc<Console> {
    let mut opts = OpenOpts::new(ORIGIN, "127.0.0.1:9");
    opts.approval_wait = Duration::from_secs(3);
    opts.config_path = Some(state.join("trust.json"));
    opts.notifier = Some(Arc::clone(push) as Arc<dyn Notifier>);
    Console::open(config, state, creds, opts).expect("console")
}

async fn lab() -> Lab {
    lab_with(|_| {}).await
}

async fn lab_with(configure: impl FnOnce(&mut TrustConfig)) -> Lab {
    let provider = provider().await;
    let upstream = upstream().await;
    let state = temp_dir("boopie-oauth-state");
    let creds = temp_dir("boopie-oauth-creds");
    write_private(&creds, "mailbox.client-secret", CLIENT_SECRET);
    let push = Arc::new(Recorder::default());
    write_private(&creds, KEY_FILE, &SealKey::generate().encode());
    let mut config = TrustConfig::parse(config_json(provider.port, upstream, CLIENT_ID).as_bytes())
        .expect("config");
    configure(&mut config);
    let console = open_config(&state, &creds, config, &push);
    let session = console
        .create_session("agent", EMAIL, "lab", &["mail".into()], 2)
        .expect("session");
    let token = console.take_reveal(&session, EMAIL).expect("token");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
    let proxy = listener.local_addr().expect("proxy addr");
    let background = Arc::clone(&console);
    let proxy_task = tokio::spawn(async move { serve_proxy(background, listener).await });
    Lab {
        proxy_task,
        console,
        proxy,
        token,
        session,
        upstream,
        provider,
        push,
        state,
        creds,
    }
}

async fn raw(addr: SocketAddr, request: String) -> String {
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.write_all(request.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.expect("read");
    String::from_utf8(buf).expect("utf-8")
}

fn call_request(lab: &Lab, method: &str, path: &str) -> String {
    format!(
        "{method} http://127.0.0.1:{}{path} HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {}\r\nAuthorization: Bearer client-supplied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        lab.upstream, lab.token
    )
}

async fn call(lab: &Lab, method: &str, path: &str) -> String {
    raw(lab.proxy, call_request(lab, method, path)).await
}

fn empty_body() -> RequestBody {
    RequestBody::new(Empty::<Bytes>::new())
}

fn get(path: &str, email: &str) -> Request<RequestBody> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header(APPROVER_HEADER, email)
        .body(empty_body())
        .expect("request")
}

fn post(path: &str, body: &str) -> Request<RequestBody> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(APPROVER_HEADER, EMAIL)
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .body(RequestBody::new(Full::new(Bytes::from(body.to_owned()))))
        .expect("request")
}

async fn send(
    console: &Arc<Console>,
    req: Request<RequestBody>,
) -> (StatusCode, HeaderMap, String) {
    let resp: Response<BoxBody> = router(Arc::clone(console))
        .oneshot(req)
        .await
        .expect("infallible");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        String::from_utf8(bytes.to_vec()).expect("utf-8"),
    )
}

async fn page(console: &Arc<Console>, path: &str) -> String {
    let (status, _, body) = send(console, get(path, EMAIL)).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

fn csrf_for(html: &str, action: &str) -> String {
    let start = html
        .find(&format!("action=\"{action}\""))
        .unwrap_or_else(|| panic!("no form for {action}: {html}"));
    let rest = &html[start..];
    let marker = "name=\"csrf\" value=\"";
    let at = rest.find(marker).expect("csrf") + marker.len();
    rest[at..at + rest[at..].find('"').expect("end")].to_owned()
}

/// Opens the consent link page and returns the provider link's query.
async fn start_consent(console: &Arc<Console>) -> (String, Vec<(String, String)>) {
    let html = page(console, "/oauth").await;
    let csrf = csrf_for(&html, "/oauth/mailbox/connect");
    let (status, _, body) = send(
        console,
        post("/oauth/mailbox/connect", &format!("csrf={csrf}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let marker = "<a href=\"https://auth.example.com/";
    let at = body.find(marker).expect("consent link") + "<a href=\"".len();
    let link = body[at..at + body[at..].find('"').expect("end")].replace("&amp;", "&");
    let url = reqwest::Url::parse(&link).expect("link");
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    (body, pairs)
}

fn param<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {key} in {pairs:?}"))
}

async fn callback(
    console: &Arc<Console>,
    query: &str,
    email: &str,
) -> (StatusCode, HeaderMap, String) {
    send(
        console,
        get(&format!("/oauth/mailbox/callback?{query}"), email),
    )
    .await
}

/// Consent all the way: the provider issues `ACCESS_1` and `REFRESH_1`.
async fn connect(lab: &Lab) -> String {
    let (_, pairs) = start_consent(&lab.console).await;
    let state = param(&pairs, "state").to_string();
    lab.provider.reply(
        200,
        &format!(
            r#"{{"access_token":"{ACCESS_1}","token_type":"Bearer","expires_in":3600,"refresh_token":"{REFRESH_1}","scope":"mail.read offline_access"}}"#
        ),
    );
    let (status, headers, body) = callback(
        &lab.console,
        &format!("state={state}&code={CODE}&scope=mail.read&iss=https%3A%2F%2Fauth.example.com"),
        EMAIL,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(
        headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("/oauth")
    );
    state
}

fn audit_lines(state: &Path) -> Vec<serde_json::Value> {
    audit_text(state)
        .lines()
        .map(|line| serde_json::from_str(line).expect("json"))
        .collect()
}

fn audit_text(state: &Path) -> String {
    std::fs::read_to_string(state.join(crate::audit::AUDIT_FILE)).unwrap_or_default()
}

fn events<'a>(lines: &'a [serde_json::Value], event: &str) -> Vec<&'a serde_json::Value> {
    lines.iter().filter(|line| line["event"] == event).collect()
}

fn stored(state: &Path) -> String {
    std::fs::read_to_string(state.join(OAUTH_FILE)).unwrap_or_default()
}

fn decision(resp: &str) -> String {
    header_value(
        resp.split("\r\n\r\n").next().unwrap_or(""),
        "x-boopie-decision",
    )
}

async fn waiting_approval(console: &Console) -> crate::console::ApprovalView {
    for _ in 0..100 {
        if let Some(approval) = console
            .approvals()
            .into_iter()
            .find(|a| a.state == crate::console::ApprovalState::Waiting)
        {
            return approval;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no approval is waiting");
}

// ---- end to end ----

fn check_private(text: &str) {
    for secret in [
        CLIENT_SECRET,
        ACCESS_1,
        ACCESS_2,
        ACCESS_3,
        REFRESH_1,
        REFRESH_2,
        CODE,
    ] {
        assert!(!text.contains(secret), "unexpected credential exposure");
    }
}

#[tokio::test]
async fn echoed_upstream_urls_are_token_free_on_both_proxy_routes() {
    let lab = lab().await;
    connect(&lab).await;
    let path = "/echo?next=2";
    let host = format!("127.0.0.1:{}", lab.upstream);
    let url = format!("http://{host}{path}");
    let reverse = format!("/r/{host}{path}");
    let request = format!(
        "GET {reverse} HTTP/1.1\r\nHost: proxy\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        lab.token
    );
    for (response, expected) in [
        (call(&lab, "GET", path).await, &url),
        (raw(lab.proxy, request).await, &reverse),
    ] {
        check_private(&response);
        assert!(!response.contains(&lab.token));
        assert!(response.starts_with("HTTP/1.1 302 "));
        let (headers, body) = response.split_once("\r\n\r\n").expect("response");
        assert_eq!(header_value(headers, "location"), *expected);
        assert_eq!(body, format!("mint=1\n{url}"));
    }
    assert_eq!(lab.provider.calls(), 1);
}

#[test]
fn state_directory_error_identifies_a_symlinked_parent_without_oauth() {
    let root = temp_dir("boopie-state-parent");
    let link = root.join("linked");
    std::fs::create_dir(root.join("state")).expect("state");
    std::fs::set_permissions(root.join("state"), std::fs::Permissions::from_mode(0o700))
        .expect("private");
    std::os::unix::fs::symlink(&root, &link).expect("parent link");
    let config = TrustConfig::parse(br#"{"vaults":[]}"#).expect("config");
    let err = Console::open(
        config,
        &link.join("state"),
        &root,
        OpenOpts::new(ORIGIN, "proxy"),
    )
    .err()
    .expect("symlinked parent");
    assert!(err.starts_with("STATE_DIRECTORY:"), "{err}");
    assert!(!root.join("state/console.lock").exists());
}

#[tokio::test]
async fn a_failed_rotation_warns_once_and_retries_until_the_new_token_survives_restart() {
    for recover_in_housekeeping in [false, true] {
        let lab = lab().await;
        connect(&lab).await;
        lab.push.take();
        let original = stored(&lab.state);
        // A directory blocks the atomic temp-file write even when tests run as root.
        let fault = lab.state.join(format!(".{OAUTH_FILE}.tmp"));
        std::fs::create_dir(&fault).expect("block saves");
        lab.console.expire_oauth_access("mailbox");
        lab.provider.reply(
            200,
            &format!(r#"{{"access_token":"{ACCESS_2}","refresh_token":"{REFRESH_2}"}}"#),
        );
        for _ in 0..2 {
            let resp = call(&lab, "GET", "/v1/inbox").await;
            assert!(resp.starts_with("HTTP/1.1 200 ") && resp.contains("mint=2"));
            check_private(&resp);
            lab.console.housekeeping();
        }
        assert_eq!(lab.provider.calls(), 2);
        assert_eq!(stored(&lab.state), original);
        let pushes = lab.push.take();
        assert_eq!(pushes.len(), 1);
        assert!(pushes[0].title.contains("OAuth token not saved"));
        assert!(pushes[0].body.contains("mailbox"));
        assert_eq!(pushes[0].priority, Priority::High);
        assert_eq!(pushes[0].click, Some(format!("{ORIGIN}/oauth")));
        check_private(&format!("{pushes:?}"));
        let html = page(&lab.console, "/oauth").await;
        assert!(html.contains("not saved"));
        check_private(&html);
        let lines = audit_lines(&lab.state);
        assert_eq!(events(&lines, "oauth_refresh")[0]["saved"], false);
        let saves = events(&lines, "oauth_save");
        assert_eq!(saves.len(), 1);
        assert_eq!(saves[0]["outcome"], "unsaved");
        assert_eq!(saves[0]["app"], "mailbox");

        std::fs::remove_dir(fault).expect("allow saves");
        if recover_in_housekeeping {
            lab.console.housekeeping();
        } else {
            assert!(call(&lab, "GET", "/v1/inbox").await.contains("mint=2"));
        }
        assert_ne!(stored(&lab.state), original);
        check_private(&stored(&lab.state));
        let html = page(&lab.console, "/oauth").await;
        assert!(!html.contains("not saved"));
        check_private(&html);
        lab.console.housekeeping();
        let lines = audit_lines(&lab.state);
        let saves = events(&lines, "oauth_save");
        assert_eq!(saves.len(), 2);
        assert_eq!(saves[1]["outcome"], "saved");
        assert!(lab.push.take().is_empty());
        assert_eq!(lab.provider.calls(), 2);
        lab.proxy_task.abort();
        let _ = lab.proxy_task.await;
        drop(lab.console);
        let again = open_console(
            &lab.state,
            &lab.creds,
            &config_json(lab.provider.port, lab.upstream, CLIENT_ID),
            &lab.push,
        );
        lab.provider
            .reply(200, &format!(r#"{{"access_token":"{ACCESS_3}"}}"#));
        again
            .oauth_access("mailbox", &lab.session)
            .await
            .expect("refresh after restart");
        assert!(lab.provider.last_body().contains(REFRESH_2));
        check_private(&audit_text(&lab.state));
    }
}

#[tokio::test]
async fn tampering_or_replacing_the_seal_key_stops_startup() {
    let lab = lab().await;
    connect(&lab).await;
    let original = stored(&lab.state);
    check_private(&original);
    lab.proxy_task.abort();
    let _ = lab.proxy_task.await;
    drop(lab.console);
    let old_key = crate::sealed::read_key(&lab.creds).expect("original key");
    let old_id = old_key.public().key_id();
    let new_key = SealKey::generate();
    let refuse = |expected: &str| {
        let config =
            TrustConfig::parse(config_json(lab.provider.port, lab.upstream, CLIENT_ID).as_bytes())
                .expect("config");
        let err = Console::open(
            config,
            &lab.state,
            &lab.creds,
            OpenOpts::new(ORIGIN, "proxy"),
        )
        .err()
        .expect("not authenticated");
        assert_eq!(err, expected);
        for key in [&old_key, &new_key] {
            let encoded = key.encode();
            let (_, material) = encoded.split_once(':').expect("key format");
            assert!(!err.contains(material));
        }
        check_private(&err);
        check_private(&audit_text(&lab.state));
    };
    let mut file: serde_json::Value = serde_json::from_str(&original).expect("file");
    assert_eq!(file["key_id"], old_id);
    let mut ciphertext = file["ciphertext"].as_str().expect("ciphertext").to_owned();
    ciphertext.replace_range(
        0..1,
        if ciphertext.starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
    file["ciphertext"] = json!(ciphertext);
    write_private(&lab.state, OAUTH_FILE, &file.to_string());
    refuse("oauth.json: damaged");
    file["key_id"] = json!(REFRESH_1);
    write_private(&lab.state, OAUTH_FILE, &file.to_string());
    refuse("oauth.json: damaged");
    write_private(&lab.state, OAUTH_FILE, &original);
    write_private(&lab.creds, KEY_FILE, &new_key.encode());
    refuse(&format!(
        "oauth.json: written under another seal_key (key id {old_id}): load that key, or remove oauth.json and connect each app again"
    ));
    assert_eq!(lab.provider.calls(), 1);
}

#[tokio::test]
async fn callback_requires_the_right_app_issuer_and_get() {
    let lab = lab_with(|config| {
        config.oauth_apps[0].issuer = Some("https://auth.example.com".into());
        let mut other = config.oauth_apps[0].clone();
        other.name = "other".into();
        config.oauth_apps.push(other);
    })
    .await;
    for (app, issuer) in [
        ("other", "&iss=https://auth.example.com"),
        ("mailbox", ""),
        ("mailbox", "&iss=https://auth.example.com/"),
        ("mailbox", "&iss=refresh-token-one"),
    ] {
        let (_, pairs) = start_consent(&lab.console).await;
        let state = param(&pairs, "state");
        let (status, _, body) = send(
            &lab.console,
            get(
                &format!("/oauth/{app}/callback?state={state}&code={CODE}{issuer}"),
                EMAIL,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        check_private(&body);
    }
    let (_, pairs) = start_consent(&lab.console).await;
    let query = format!(
        "state={}&code={CODE}&iss=https://auth.example.com",
        param(&pairs, "state")
    );
    let mut request = get(&format!("/oauth/mailbox/callback?{query}"), EMAIL);
    *request.method_mut() = http::Method::HEAD;
    let (status, _, body) = send(&lab.console, request).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(body.is_empty());
    assert_eq!(lab.provider.calls(), 0);
    lab.provider.reply(200, &format!(r#"{{"access_token":"{ACCESS_1}","refresh_token":"{REFRESH_1}","scope":"mail.read mail.send {REFRESH_1}"}}"#));
    assert_eq!(
        callback(&lab.console, &query, EMAIL).await.0,
        StatusCode::SEE_OTHER
    );
    let html = page(&lab.console, "/oauth").await;
    assert!(html.contains("granted additional scopes"));
    assert_eq!(
        events(&audit_lines(&lab.state), "oauth_connect")
            .last()
            .expect("connect")["extra_scopes"],
        true
    );
    check_private(&html);
    check_private(&audit_text(&lab.state));
    check_private(&format!("{:?}", lab.push.take()));
}

#[tokio::test]
async fn denied_limited_and_unanswered_calls_do_not_refresh() {
    let lab = lab().await;
    connect(&lab).await;
    assert!(
        call(&lab, "GET", "/limited")
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    lab.console.expire_oauth_access("mailbox");
    for (method, path, status) in [
        ("GET", "/blocked", 403),
        ("GET", "/never", 403),
        ("GET", "/limited", 429),
        ("POST", "/v1/write", 403),
    ] {
        let resp = call(&lab, method, path).await;
        assert!(
            resp.starts_with(&format!("HTTP/1.1 {status} ")),
            "{path}: {resp}"
        );
        if method == "POST" {
            assert_eq!(decision(&resp), "approval_timeout");
        }
        assert_eq!(lab.provider.calls(), 1, "{path} tried to refresh");
        check_private(&resp);
    }
    assert!(events(&audit_lines(&lab.state), "oauth_refresh").is_empty());
}

#[tokio::test]
async fn unauthorized_evicts_only_the_mint_that_was_sent_and_never_replays() {
    let lab = lab().await;
    connect(&lab).await;
    let old = lab
        .console
        .oauth_access("mailbox", &lab.session)
        .await
        .expect("mint");
    let resp = call(&lab, "GET", "/revoked").await;
    assert!(resp.starts_with("HTTP/1.1 401 "));
    assert_eq!(lab.provider.calls(), 1);
    lab.provider
        .reply(200, &format!(r#"{{"access_token":"{ACCESS_1}"}}"#));
    assert!(call(&lab, "GET", "/v1/inbox").await.contains("mint=1"));
    assert_eq!(lab.provider.calls(), 2);
    lab.console.reject_oauth_access("mailbox", &old);
    assert!(call(&lab, "GET", "/v1/inbox").await.contains("mint=1"));
    assert_eq!(lab.provider.calls(), 2);
}

#[tokio::test]
async fn revocation_is_authenticated_best_effort_and_never_echoes_the_response() {
    use crate::admin_api::SwitchAction;
    for (status, outcome, paused) in [
        (200, "ok", false),
        (503, "failed", false),
        (200, "ok", true),
        (503, "failed", true),
    ] {
        let lab = lab_with(|config| {
            // Substitute a loopback test endpoint after HTTPS validation.
            let app = &mut config.oauth_apps[0];
            app.revocation_url = Some(app.token_url.replace("/token", "/revoke"));
        })
        .await;
        connect(&lab).await;
        if paused {
            lab.console
                .kill_switch(SwitchAction::On, None, EMAIL)
                .await
                .expect("pause");
        }
        lab.provider
            .reply(status, &format!("{REFRESH_1} {CLIENT_SECRET}"));
        lab.console
            .disconnect_oauth("mailbox", EMAIL)
            .await
            .expect("disconnect");
        assert!(!lab.state.join(OAUTH_FILE).exists());
        let form: Vec<(String, String)> =
            serde_urlencoded::from_str(&lab.provider.last_body()).expect("form");
        assert_eq!(param(&form, "token"), REFRESH_1);
        assert_eq!(param(&form, "token_type_hint"), "refresh_token");
        assert_eq!(
            lab.provider.seen.lock().expect("seen")[1].request_line,
            "POST /revoke HTTP/1.1"
        );
        assert!(
            lab.provider.seen.lock().expect("seen")[1]
                .authorization
                .starts_with("Basic ")
        );
        let resp = call(&lab, "GET", "/v1/inbox").await;
        assert_eq!(
            decision(&resp),
            if paused {
                "denied"
            } else {
                "credential_unavailable"
            }
        );
        assert!(lab.console.oauth_apps()[0].connection.is_none());
        assert_eq!(lab.provider.calls(), 2);
        assert_eq!(
            events(&audit_lines(&lab.state), "oauth_revoke")[0]["outcome"],
            outcome
        );
        check_private(&resp);
        check_private(&audit_text(&lab.state));
        check_private(&format!("{:?}", lab.push.take()));
        check_private(&page(&lab.console, "/oauth").await);
    }
}

#[tokio::test]
async fn paused_disconnect_does_not_revoke_through_a_replaced_app() {
    use crate::admin_api::SwitchAction::On;
    let lab = lab_with(|config| {
        let app = &mut config.oauth_apps[0];
        app.revocation_url = Some(app.token_url.replace("/token", "/revoke"));
    })
    .await;
    connect(&lab).await;
    let c = &lab.console;
    c.kill_switch(On, None, EMAIL).await.expect("pause");
    let (ready, release) = c.intercept_dispatch();
    let change = async {
        ready.await.expect("pre-revocation");
        std::fs::write(
            lab.state.join("trust.json"),
            config_json(lab.provider.port, lab.upstream, "replacement"),
        )
        .expect("config");
        c.reload("operator").expect("reload");
        release.send(()).expect("continue");
    };
    let (result, ()) = tokio::join!(c.disconnect_oauth("mailbox", EMAIL), change);
    result.expect("local removal");
    assert!(c.oauth_apps()[0].connection.is_none());
    assert_eq!(lab.provider.calls(), 1);
    assert_eq!(
        events(&audit_lines(&lab.state), "oauth_revoke")[0]["outcome"],
        "failed"
    );
    check_private(&audit_text(&lab.state));
    check_private(&format!("{:?}", lab.push.take()));
    check_private(&page(c, "/oauth").await);
}

#[tokio::test]
async fn a_consent_cannot_dispatch_after_a_pause_and_resume() {
    use crate::admin_api::SwitchAction::{Off, On};
    let lab = lab().await;
    let c = &lab.console;
    let (_, pairs) = start_consent(c).await;
    let (ready, release) = c.intercept_dispatch();
    let change = async {
        ready.await.expect("pre-exchange");
        c.kill_switch(On, None, EMAIL).await.expect("pause");
        c.kill_switch(Off, None, EMAIL).await.expect("resume");
        release.send(()).expect("continue");
    };
    let consent = c.finish_oauth_consent(
        "mailbox",
        EMAIL,
        None,
        Some(param(&pairs, "state")),
        Some(CODE),
        None,
    );
    let (result, ()) = tokio::join!(consent, change);
    check_private(result.expect_err("consent retired").message());
    assert_eq!(lab.provider.calls(), 0);
    check_private(&audit_text(&lab.state));
    check_private(&format!("{:?}", lab.push.take()));
    check_private(&page(c, "/oauth").await);
}

#[tokio::test]
async fn machine_revoke_drains_only_its_session_bound_oauth_exchange() {
    let lab = lab().await;
    let c = &lab.console;
    let key = c
        .create_machine(EMAIL, "worker", "lab".into(), vec!["mail".into()], 1, 1)
        .expect("machine");
    let id = c.machines()[0].id.clone();
    let token = c.machine_session(&key, &["mail".into()], 1).expect("child");
    let sid = lock(&c.inner)
        .sessions
        .find_token(&token)
        .expect("session")
        .id
        .clone();
    let turn = c.oauth_turn("mailbox").expect("app");
    let permit = c
        .exchange_permit("mailbox", &turn, Some(&sid))
        .expect("refresh");
    let other = c
        .exchange_permit("mailbox", &turn, Some(&lab.session))
        .expect("unrelated");
    let revoke = c.change_machine(EMAIL, &id, "revoke");
    tokio::pin!(revoke);
    tokio::select! {
        biased;
        _ = &mut revoke => panic!("lost the registered exchange"),
        _ = std::future::ready(()) => {}
    }
    assert!(c.exchange_permit("mailbox", &turn, Some(&sid)).is_err());
    let error = token_request(
        c.http(),
        c.config().oauth_app("mailbox").expect("app"),
        Some(&CLIENT_SECRET.to_string()),
        TokenGrant::Refresh(REFRESH_1),
        permit,
    )
    .await
    .err();
    assert_eq!(error, Some(TokenError::Failed("session_ended")));
    revoke.await.expect("child drained");
    assert!(!other.revoked());
    assert_eq!(lab.provider.calls(), 0);
    check_private(&audit_text(&lab.state));
}

#[tokio::test]
async fn pause_before_oauth_registration_blocks_the_mint_and_cached_forward() {
    use crate::admin_api::SwitchAction::{Off, On};
    for refresh in [false, true] {
        let lab = lab().await;
        connect(&lab).await;
        let c = &lab.console;
        if refresh {
            c.expire_oauth_access("mailbox");
        }
        let (ready, release) = c.intercept_dispatch();
        let change = async {
            ready.await.expect("pre-dispatch");
            c.kill_switch(On, None, EMAIL).await.expect("pause");
            c.kill_switch(Off, None, EMAIL).await.expect("resume");
            release.send(()).expect("continue");
        };
        let (resp, ()) = tokio::join!(call(&lab, "GET", "/v1/inbox"), change);
        assert_eq!(lab.provider.calls(), 1);
        assert_eq!(
            decision(&resp),
            if refresh {
                "credential_unavailable"
            } else {
                "denied"
            }
        );
        check_private(&resp);
        check_private(&audit_text(&lab.state));
        check_private(&format!("{:?}", lab.push.take()));
        check_private(&page(c, "/oauth").await);
    }
}

#[tokio::test]
async fn consent_mints_refreshes_and_rotates_and_no_token_leaks() {
    let lab = lab().await;
    let mut shown: Vec<String> = Vec::new();

    let before = call(&lab, "GET", "/v1/inbox").await;
    assert!(before.starts_with("HTTP/1.1 502 "), "{before}");
    assert_eq!(decision(&before), "credential_unavailable");
    assert_eq!(lab.provider.calls(), 0, "nothing to refresh before consent");
    shown.push(before);

    let html = page(&lab.console, "/oauth").await;
    assert!(html.contains("Not connected."), "{html}");
    assert!(
        html.contains("https://boopie.example.com/oauth/mailbox/callback"),
        "the redirect URI to register is shown: {html}"
    );
    assert!(html.contains("lab/mail"), "{html}");
    shown.push(html);

    let (link_page, pairs) = start_consent(&lab.console).await;
    shown.push(link_page);
    assert_eq!(param(&pairs, "response_type"), "code");
    assert_eq!(param(&pairs, "client_id"), CLIENT_ID);
    assert_eq!(
        param(&pairs, "redirect_uri"),
        "https://boopie.example.com/oauth/mailbox/callback"
    );
    assert_eq!(param(&pairs, "scope"), "mail.read offline_access");
    assert_eq!(param(&pairs, "code_challenge_method"), "S256");
    assert_eq!(param(&pairs, "access_type"), "offline");
    let state = param(&pairs, "state").to_string();
    let challenge = param(&pairs, "code_challenge").to_string();
    assert_eq!(state.len(), 64);

    lab.provider.reply(
        200,
        &format!(
            r#"{{"access_token":"{ACCESS_1}","token_type":"Bearer","expires_in":3600,"refresh_token":"{REFRESH_1}","scope":"mail.read offline_access"}}"#
        ),
    );
    let (status, headers, body) = callback(
        &lab.console,
        &format!("state={state}&code={CODE}&scope=mail.read&iss=https%3A%2F%2Fauth.example.com"),
        EMAIL,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(
        headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("/oauth")
    );
    shown.push(body);

    let verifier = {
        let seen = lab.provider.seen.lock().expect("seen");
        assert_eq!(seen.len(), 1);
        let exchange = &seen[0];
        assert_eq!(exchange.content_type, "application/x-www-form-urlencoded");
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        );
        assert_eq!(exchange.authorization, expected);
        let form: Vec<(String, String)> = serde_urlencoded::from_str(&exchange.body).expect("form");
        assert_eq!(param(&form, "grant_type"), "authorization_code");
        assert_eq!(param(&form, "code"), CODE);
        assert_eq!(
            param(&form, "redirect_uri"),
            "https://boopie.example.com/oauth/mailbox/callback"
        );
        assert!(
            !exchange.body.contains("client_secret"),
            "basic auth keeps the secret out of the body"
        );
        let verifier = param(&form, "code_verifier").to_string();
        let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(digest, challenge, "the verifier matches the challenge");
        verifier
    };

    let file = stored(&lab.state);
    assert!(file.contains("ciphertext"));
    let first_file = file.clone();
    for needle in [REFRESH_1, ACCESS_1, CODE, CLIENT_SECRET, verifier.as_str()] {
        assert!(!file.contains(needle), "{needle} was stored");
    }
    let mode = std::fs::metadata(lab.state.join(OAUTH_FILE))
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let (again, _, again_body) =
        callback(&lab.console, &format!("state={state}&code={CODE}"), EMAIL).await;
    assert_eq!(again, StatusCode::BAD_REQUEST, "a state is used once");
    assert!(
        again_body.contains("expired or was already used"),
        "{again_body}"
    );
    shown.push(again_body);
    assert_eq!(lab.provider.calls(), 1);

    let html = page(&lab.console, "/oauth").await;
    assert!(html.contains("Connected by approver@example.com"), "{html}");
    assert!(html.contains("/oauth/mailbox/disconnect"), "{html}");
    shown.push(html);

    let first = call(&lab, "GET", "/v1/inbox").await;
    assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
    assert!(first.contains("mint=1\n"), "{first}");
    assert!(!first.contains("client-supplied"), "{first}");
    shown.push(first);
    assert_eq!(
        lab.provider.calls(),
        1,
        "the consent's access token is used"
    );

    // One minute of the original hour remains: real cache lookup must
    // refresh early, without waiting for expiry or a 401.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3540)).await;
    tokio::time::resume();
    lab.provider.reply(
        200,
        &format!(
            r#"{{"access_token":"{ACCESS_2}","token_type":"bearer","expires_in":"1800","refresh_token":"{REFRESH_2}"}}"#
        ),
    );
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let request = call_request(&lab, "GET", "/v1/inbox");
        let proxy = lab.proxy;
        tasks.push(tokio::spawn(async move { raw(proxy, request).await }));
    }
    for task in tasks {
        let resp = task.await.expect("task");
        assert!(resp.contains("mint=2\n"), "{resp}");
        shown.push(resp);
    }
    assert_eq!(lab.provider.calls(), 2, "one refresh for four forwards");
    let refresh: Vec<(String, String)> =
        serde_urlencoded::from_str(&lab.provider.last_body()).expect("form");
    assert_eq!(param(&refresh, "grant_type"), "refresh_token");
    assert_eq!(param(&refresh, "refresh_token"), REFRESH_1);
    let file = stored(&lab.state);
    assert!(!file.contains(REFRESH_2) && !file.contains(REFRESH_1));
    let nonce = |file: &str| {
        serde_json::from_str::<serde_json::Value>(file).expect("envelope")["nonce"].clone()
    };
    assert_ne!(nonce(&first_file), nonce(&file));
    assert!(!file.contains(ACCESS_2), "{file}");

    let request = call_request(&lab, "POST", "/v1/send");
    let proxy = lab.proxy;
    let held = tokio::spawn(async move { raw(proxy, request).await });
    let approval = waiting_approval(&lab.console).await;
    assert_eq!(approval.service, "mail");
    shown.push(page(&lab.console, &format!("/approvals/{}", approval.id)).await);
    shown.push(page(&lab.console, "/").await);
    lab.console
        .decide_approval(&approval.id, EMAIL, true)
        .expect("approve");
    let sent = held.await.expect("task");
    assert!(sent.contains("mint=2\n"), "{sent}");
    shown.push(sent);

    let session = raw(
        lab.proxy,
        format!(
            "GET /.boopie/v1/session HTTP/1.1\r\nHost: proxy\r\nProxy-Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
            lab.token
        ),
    )
    .await;
    assert!(session.starts_with("HTTP/1.1 200 "), "{session}");
    for needle in ["mailbox", "oauth", "Bearer", "auth.example.com"] {
        assert!(!session.contains(needle), "{needle} in {session}");
    }
    shown.push(session);

    lab.console.expire_oauth_access("mailbox");
    lab.provider.reply(
        400,
        &format!(r#"{{"error":"invalid_grant","error_description":"{REFRESH_2} was revoked"}}"#),
    );
    let refused = call(&lab, "GET", "/v1/inbox").await;
    assert!(refused.starts_with("HTTP/1.1 502 "), "{refused}");
    assert_eq!(decision(&refused), "credential_unavailable");
    shown.push(refused);
    assert!(
        lab.provider.last_body().contains(REFRESH_2),
        "rotated token used"
    );
    assert!(!lab.state.join(OAUTH_FILE).exists());
    let html = page(&lab.console, "/oauth").await;
    assert!(html.contains("refused the refresh token"), "{html}");
    shown.push(html);
    let after = call(&lab, "GET", "/v1/inbox").await;
    assert!(after.starts_with("HTTP/1.1 502 "), "{after}");
    assert_eq!(lab.provider.calls(), 3, "a dropped token is not sent again");
    shown.push(after);

    let pushes = lab.push.take();
    assert_eq!(pushes.len(), 3, "connect, approval and lost consent");
    assert!(pushes[0].body.contains(EMAIL) && pushes[0].body.contains("mailbox"));
    let lost = &pushes[2];
    assert_eq!(lost.title, "boopie: OAuth consent needed");
    assert_eq!(lost.priority, crate::push::Priority::High);
    assert_eq!(
        lost.click.as_deref(),
        Some("https://boopie.example.com/oauth")
    );
    for push in &pushes {
        shown.push(format!("{} {} {:?}", push.title, push.body, push.click));
    }
    shown.push(page(&lab.console, &format!("/sessions/{}", lab.session)).await);
    shown.push(page(&lab.console, "/sessions").await);

    let lines = audit_lines(&lab.state);
    assert_eq!(events(&lines, "oauth_consent_start").len(), 1);
    let connects = events(&lines, "oauth_connect");
    assert_eq!(connects.len(), 1, "{lines:?}");
    assert_eq!(connects[0]["outcome"], "connected");
    assert_eq!(connects[0]["by"], EMAIL);
    assert_eq!(connects[0]["scope"], "mail.read offline_access");
    assert_eq!(connects[0]["extra_scopes"], false);
    assert_eq!(
        connects[0]["iss_sha256"],
        hex::encode(Sha256::digest(b"https://auth.example.com"))
    );
    let refreshes = events(&lines, "oauth_refresh");
    assert_eq!(refreshes.len(), 2, "{lines:?}");
    assert!(refreshes.iter().all(|line| line["session"] == lab.session));
    assert_eq!(refreshes[0]["outcome"], "ok");
    assert_eq!(refreshes[0]["rotated"], true);
    assert_eq!(refreshes[0]["expires_in"], 1800);
    assert_eq!(refreshes[1]["outcome"], "refused");
    assert_eq!(refreshes[1]["error"], "invalid_grant");
    let disconnects = events(&lines, "oauth_disconnect");
    assert_eq!(disconnects.len(), 1);
    assert_eq!(
        disconnects[0]["reason"],
        "the provider refused the refresh token"
    );
    let unavailable = events(&lines, "credential_unavailable");
    assert_eq!(unavailable.len(), 3);
    assert!(unavailable.iter().all(|line| line["source"] == "oauth"));
    shown.push(audit_text(&lab.state));

    let seal_key = std::fs::read_to_string(lab.creds.join(KEY_FILE)).expect("key");
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"));
    for needle in [
        CLIENT_SECRET,
        CODE,
        verifier.as_str(),
        ACCESS_1,
        ACCESS_2,
        REFRESH_1,
        REFRESH_2,
        basic.as_str(),
        seal_key.trim(),
        lab.token.as_str(),
    ] {
        for text in &shown {
            assert!(!text.contains(needle), "{needle} was shown: {text}");
        }
    }
}

#[tokio::test]
async fn a_consent_is_bound_to_its_approver_and_a_refusal_is_recorded() {
    let lab = lab().await;
    let (_, pairs) = start_consent(&lab.console).await;
    let state = param(&pairs, "state").to_string();
    let (status, _, body) =
        callback(&lab.console, &format!("state={state}&code={CODE}"), OTHER).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, _) = callback(&lab.console, &format!("state={state}&code={CODE}"), EMAIL).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a state tried by someone else is spent"
    );
    let (status, _, _) = callback(&lab.console, &format!("code={CODE}"), EMAIL).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = callback(
        &lab.console,
        &format!("state={}&code={CODE}", "a".repeat(64)),
        EMAIL,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(lab.provider.calls(), 0);

    let (_, pairs) = start_consent(&lab.console).await;
    let state = param(&pairs, "state").to_string();
    let (status, _, body) = callback(
        &lab.console,
        &format!("state={state}&error=access_denied&error_description=No+{CODE}"),
        EMAIL,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("did not give consent (access_denied)"),
        "{body}"
    );
    assert!(!body.contains(CODE), "{body}");

    let (_, pairs) = start_consent(&lab.console).await;
    let state = param(&pairs, "state").to_string();
    let (status, _, body) = callback(
        &lab.console,
        &format!("state={state}&error=%3Cscript%3E"),
        EMAIL,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("(unknown)") && !body.contains("<script>"),
        "{body}"
    );
    assert_eq!(lab.provider.calls(), 0);

    let lines = audit_lines(&lab.state);
    let connects = events(&lines, "oauth_connect");
    assert_eq!(connects.len(), 2);
    assert!(connects.iter().all(|line| line["outcome"] == "refused"));
    assert_eq!(connects[0]["error"], "access_denied");
    assert_eq!(connects[1]["error"], "unknown");
    assert!(!stored(&lab.state).contains("refresh"));
}

#[tokio::test]
async fn a_consent_without_a_refresh_token_or_with_a_failing_endpoint_stores_nothing() {
    let lab = lab().await;
    let (_, pairs) = start_consent(&lab.console).await;
    let state = param(&pairs, "state").to_string();
    lab.provider.reply(
        200,
        &format!(r#"{{"access_token":"{ACCESS_1}","expires_in":3600}}"#),
    );
    let (status, _, body) =
        callback(&lab.console, &format!("state={state}&code={CODE}"), EMAIL).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("no refresh token"), "{body}");
    let resp = call(&lab, "GET", "/v1/inbox").await;
    assert!(
        resp.starts_with("HTTP/1.1 502 "),
        "the access token is not kept either: {resp}"
    );

    let (_, pairs) = start_consent(&lab.console).await;
    let state = param(&pairs, "state").to_string();
    lab.provider
        .reply(500, &format!(r#"<p>{CLIENT_SECRET} {CODE} broke</p>"#));
    let (status, _, body) =
        callback(&lab.console, &format!("state={state}&code={CODE}"), EMAIL).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body.contains("(server_error)"), "{body}");
    for needle in [CLIENT_SECRET, CODE, ACCESS_1] {
        assert!(!body.contains(needle), "{needle} in {body}");
    }
    assert_eq!(stored(&lab.state), "", "nothing is stored");
    let lines = audit_lines(&lab.state);
    let connects = events(&lines, "oauth_connect");
    assert_eq!(connects.len(), 2);
    assert_eq!(connects[0]["error"], "no_refresh_token");
    assert_eq!(connects[1]["error"], "server_error");
    let audit = audit_text(&lab.state);
    for needle in [CLIENT_SECRET, CODE, ACCESS_1] {
        assert!(!audit.contains(needle), "{needle} in the audit log");
    }
}

#[tokio::test]
async fn a_failed_refresh_waits_before_it_asks_again() {
    let lab = lab().await;
    connect(&lab).await;
    lab.console.expire_oauth_access("mailbox");
    let before = stored(&lab.state);
    lab.provider.reply(503, &format!("{REFRESH_1} unavailable"));
    let first = call(&lab, "GET", "/v1/inbox").await;
    assert!(first.starts_with("HTTP/1.1 502 "), "{first}");
    let second = call(&lab, "GET", "/v1/inbox").await;
    assert!(second.starts_with("HTTP/1.1 502 "), "{second}");
    assert_eq!(lab.provider.calls(), 2, "the consent, then one refresh");
    assert_eq!(
        stored(&lab.state),
        before,
        "an outage does not drop the token"
    );
    let lines = audit_lines(&lab.state);
    let refreshes = events(&lines, "oauth_refresh");
    assert_eq!(refreshes.len(), 1);
    assert_eq!(refreshes[0]["outcome"], "failed");
    assert_eq!(refreshes[0]["error"], "server_error");
    let audit = audit_text(&lab.state);
    assert!(!audit.contains(REFRESH_1), "{audit}");
    assert!(
        lab.push.take().len() == 1,
        "an outage is not a lost consent"
    );
}

#[tokio::test]
async fn disconnect_forgets_the_refresh_token() {
    let lab = lab().await;
    connect(&lab).await;
    let html = page(&lab.console, "/oauth").await;
    let (_, pending) = start_consent(&lab.console).await;
    let csrf = csrf_for(&html, "/oauth/mailbox/disconnect");
    let (status, _, _) = send(&lab.console, post("/oauth/mailbox/disconnect", "csrf=nope")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, headers, _) = send(
        &lab.console,
        post("/oauth/mailbox/disconnect", &format!("csrf={csrf}")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("/oauth")
    );
    assert!(!lab.state.join(OAUTH_FILE).exists());
    let pushes = lab.push.take();
    assert_eq!(pushes.len(), 2);
    assert!(pushes[1].body.contains(EMAIL) && pushes[1].body.contains("disconnected mailbox"));
    check_private(&format!("{pushes:?}"));
    let query = format!("state={}&code={CODE}", param(&pending, "state"));
    assert_eq!(
        callback(&lab.console, &query, EMAIL).await.0,
        StatusCode::BAD_REQUEST
    );
    let resp = call(&lab, "GET", "/v1/inbox").await;
    assert!(
        resp.starts_with("HTTP/1.1 502 "),
        "the access token is gone too: {resp}"
    );
    assert_eq!(lab.provider.calls(), 1);
    let html = page(&lab.console, "/oauth").await;
    assert!(html.contains("Not connected."), "{html}");
    let lines = audit_lines(&lab.state);
    let disconnects = events(&lines, "oauth_disconnect");
    assert_eq!(disconnects.len(), 1);
    assert_eq!(disconnects[0]["by"], EMAIL);
    assert_eq!(disconnects[0]["had_token"], true);

    let (status, _, _) = send(&lab.console, post("/oauth/nope/connect", "csrf=x")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a bad CSRF token is refused first"
    );
}

#[tokio::test]
async fn a_stored_token_survives_a_restart_and_is_dropped_when_its_app_changes() {
    let lab = lab().await;
    connect(&lab).await;
    let up = lab.upstream;
    let port = lab.provider.port;

    let config = TrustConfig::parse(config_json(port, up, CLIENT_ID).as_bytes()).expect("config");
    let err = Console::open(
        config,
        &lab.state,
        &lab.creds,
        OpenOpts::new(ORIGIN, "proxy"),
    )
    .err()
    .expect("second console");
    assert!(err.contains("console.lock"));
    check_private(&err);
    lab.proxy_task.abort();
    let _ = lab.proxy_task.await;
    drop(lab.console);
    let again = open_console(
        &lab.state,
        &lab.creds,
        &config_json(port, up, CLIENT_ID),
        &lab.push,
    );
    assert!(
        again.oauth_apps()[0].connection.is_some(),
        "kept across a restart"
    );
    let session = again
        .create_session("agent", EMAIL, "lab", &["mail".into()], 2)
        .expect("session");
    let token = again.take_reveal(&session, EMAIL).expect("token");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
    let proxy = listener.local_addr().expect("addr");
    let background = Arc::clone(&again);
    let task = tokio::spawn(async move { serve_proxy(background, listener).await });
    lab.provider.reply(
        200,
        &format!(r#"{{"access_token":"{ACCESS_3}","expires_in":600}}"#),
    );
    let resp = raw(
        proxy,
        format!(
            "GET http://127.0.0.1:{up}/v1/inbox HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        resp.contains("mint=3\n"),
        "a restart refreshes on first use: {resp}"
    );
    assert!(lab.provider.last_body().contains(REFRESH_1));
    task.abort();
    let _ = task.await;
    drop(again);

    let changed = open_console(
        &lab.state,
        &lab.creds,
        &config_json(port, up, "another-client"),
        &lab.push,
    );
    assert!(
        changed.oauth_apps()[0].connection.is_none() && !lab.state.join(OAUTH_FILE).exists(),
        "a token is not sent to a client it was not issued to"
    );
    let lines = audit_lines(&lab.state);
    let disconnects = events(&lines, "oauth_disconnect");
    assert_eq!(disconnects.len(), 1);
    assert_eq!(
        disconnects[0]["reason"],
        "the app's issuer, token URL or client id changed"
    );
    let pushes = lab.push.take();
    assert_eq!(pushes.len(), 2);
    assert!(pushes[1].body.contains(EMAIL) && pushes[1].body.contains("Dropped mailbox"));
    check_private(&format!("{pushes:?}"));
    assert!(!audit_text(&lab.state).contains(REFRESH_1));
}

#[tokio::test]
async fn a_damaged_or_open_token_file_stops_startup() {
    let state = temp_dir("boopie-oauth-damaged");
    let creds = temp_dir("boopie-oauth-damaged-creds");
    write_private(&creds, "mailbox.client-secret", CLIENT_SECRET);
    let json = config_json(9, 9, CLIENT_ID);
    let config = || TrustConfig::parse(json.as_bytes()).expect("config");
    let err = Console::open(config(), &state, &creds, OpenOpts::new(ORIGIN, "proxy"))
        .err()
        .expect("missing key");
    assert!(err.contains("seal_key: missing"));
    write_private(&creds, KEY_FILE, &SealKey::generate().encode());
    write_private(&state, OAUTH_FILE, "{\"version\":1,\"grants\":[{}]}");
    let err = Console::open(
        config(),
        &state,
        &creds,
        OpenOpts::new(ORIGIN, "127.0.0.1:9"),
    )
    .err()
    .expect("damaged");
    assert!(err.contains(OAUTH_FILE), "{err}");
    std::fs::write(state.join(OAUTH_FILE), "{\"version\":1,\"grants\":[]}").expect("write");
    std::fs::set_permissions(
        state.join(OAUTH_FILE),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("chmod");
    let err = Console::open(
        config(),
        &state,
        &creds,
        OpenOpts::new(ORIGIN, "127.0.0.1:9"),
    )
    .err()
    .expect("open to others");
    assert!(err.contains("refused (mode)"), "{err}");

    std::fs::remove_file(state.join(OAUTH_FILE)).expect("remove");
    std::os::unix::fs::symlink(creds.join(KEY_FILE), state.join(OAUTH_FILE)).expect("symlink");
    let err = Console::open(config(), &state, &creds, OpenOpts::new(ORIGIN, "proxy"))
        .err()
        .expect("symlink refused");
    assert!(err.contains("oauth.json: refused"));
    let missing = temp_dir("boopie-oauth-no-secret");
    let err = Console::open(
        config(),
        &temp_dir("boopie-oauth-state2"),
        &missing,
        OpenOpts::new(ORIGIN, "127.0.0.1:9"),
    )
    .err()
    .expect("no client secret file");
    assert!(err.contains("mailbox.client-secret"), "{err}");
    assert!(!err.contains(CLIENT_SECRET), "{err}");
}

#[tokio::test]
async fn post_and_public_clients_send_their_id_in_the_body() {
    let provider = provider().await;
    let token_url = format!("http://127.0.0.1:{}/token", provider.port);
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let app = |client_auth| OAuthApp {
        name: "mailbox".into(),
        authorize_url: "https://auth.example.com/authorize".into(),
        token_url: token_url.clone(),
        issuer: None,
        api_hosts: vec!["api.example.com".into()],
        revocation_url: None,
        client_id: CLIENT_ID.into(),
        client_secret: None,
        client_auth,
        scopes: Vec::new(),
        authorize_params: Vec::new(),
    };
    let guard = || crate::console::DispatchGuard {
        _global: tokio::sync::watch::channel(()).1,
        machine: None,
    };
    let secret = CLIENT_SECRET.to_string();
    provider.reply(200, r#"{"access_token":"a1"}"#);
    token_request(
        &http,
        &app(ClientAuth::Post),
        Some(&secret),
        TokenGrant::Refresh(REFRESH_1),
        guard(),
    )
    .await
    .expect("post");
    provider.reply(200, r#"{"access_token":"a2"}"#);
    token_request(
        &http,
        &app(ClientAuth::Public),
        None,
        TokenGrant::Refresh(REFRESH_1),
        guard(),
    )
    .await
    .expect("public");
    let missing = token_request(
        &http,
        &app(ClientAuth::Basic),
        None,
        TokenGrant::Refresh(REFRESH_1),
        guard(),
    )
    .await
    .err();
    assert_eq!(missing, Some(TokenError::Failed("no_client_secret")));
    let seen = provider.seen.lock().expect("seen");
    assert_eq!(seen.len(), 2);
    let post: Vec<(String, String)> = serde_urlencoded::from_str(&seen[0].body).expect("form");
    assert_eq!(param(&post, "client_id"), CLIENT_ID);
    assert_eq!(param(&post, "client_secret"), CLIENT_SECRET);
    assert!(seen[0].authorization.is_empty());
    let public: Vec<(String, String)> = serde_urlencoded::from_str(&seen[1].body).expect("form");
    assert_eq!(param(&public, "client_id"), CLIENT_ID);
    assert!(!seen[1].body.contains("client_secret"));
    assert!(seen[1].authorization.is_empty());
}

#[tokio::test]
async fn in_flight_refreshes_and_first_consents_survive_only_an_unchanged_binding() {
    for (refresh, client) in [
        (true, "new-client"),
        (false, "new-client"),
        (true, CLIENT_ID),
        (false, CLIENT_ID),
    ] {
        let lab = lab().await;
        let console = &lab.console;
        if refresh {
            connect(&lab).await;
            console.expire_oauth_access("mailbox");
        }
        let (_, pairs) = start_consent(console).await;
        let state = param(&pairs, "state");
        lab.provider.reply(
            200,
            &format!(r#"{{"access_token":"{ACCESS_2}","refresh_token":"{REFRESH_2}"}}"#),
        );
        let exchange = async {
            if refresh {
                console.oauth_access("mailbox", &lab.session).await.is_ok()
            } else {
                console
                    .finish_oauth_consent("mailbox", EMAIL, None, Some(state), Some(CODE), None)
                    .await
                    .is_ok()
            }
        };
        // Stop polling the exchange once the provider has the request. No
        // timing assumptions about how long the provider takes to answer.
        tokio::pin!(exchange);
        tokio::select! {
            biased;
            _ = lab.provider.received.notified() => {}
            _ = &mut exchange => panic!("expected a token request"),
        }
        std::fs::write(
            lab.state.join("trust.json"),
            config_json(lab.provider.port, lab.upstream, client),
        )
        .expect("write config");
        console.reload("test").expect("reload");
        if client == CLIENT_ID {
            assert!(exchange.await, "unchanged exchange failed");
            assert!(console.oauth_apps()[0].connection.is_some());
            continue;
        }
        assert!(!exchange.await, "old exchange succeeded");
        assert!(console.oauth_apps()[0].connection.is_none());
        let calls = lab.provider.calls();
        let err = console
            .oauth_access("mailbox", &lab.session)
            .await
            .expect_err("old access token cached");
        assert!(err.contains("not connected"), "{err}");
        assert_eq!(lab.provider.calls(), calls);
        assert!(audit_text(&lab.state).contains("app_changed"));
    }
}

#[tokio::test]
async fn kill_switch_retires_an_in_flight_refresh_and_pending_consents() {
    use crate::admin_api::SwitchAction;
    let lab = lab().await;
    connect(&lab).await;
    let console = &lab.console;
    console.expire_oauth_access("mailbox");
    let (_, pairs) = start_consent(console).await;
    lab.provider
        .reply(200, &format!(r#"{{"access_token":"{ACCESS_2}"}}"#));
    let exchange = console.oauth_access("mailbox", &lab.session);
    tokio::pin!(exchange);
    tokio::select! {
        biased;
        _ = lab.provider.received.notified() => {}
        _ = &mut exchange => panic!("expected a token request"),
    }
    let pause = console.kill_switch(SwitchAction::On, None, EMAIL);
    tokio::pin!(pause);
    tokio::select! {
        biased;
        _ = &mut pause => panic!("pause returned before token handoff"),
        _ = tokio::task::yield_now() => {}
    }
    assert!(console.start_oauth_consent("mailbox", EMAIL).is_err());
    assert!(console.oauth_access("mailbox", &lab.session).await.is_err());
    let (result, paused) = tokio::join!(exchange, pause);
    paused.expect("pause drained");
    assert!(result.is_err());
    console
        .kill_switch(SwitchAction::Off, None, EMAIL)
        .await
        .expect("resume");
    assert!(
        console
            .finish_oauth_consent(
                "mailbox",
                EMAIL,
                None,
                Some(param(&pairs, "state")),
                Some(CODE),
                None
            )
            .await
            .is_err()
    );
    assert!(
        console.oauth_apps()[0]
            .connection
            .as_ref()
            .expect("still connected")
            .access_expires_unix
            .is_none()
    );
    check_private(&audit_text(&lab.state));
}

#[tokio::test]
async fn a_reload_that_changes_the_app_drops_its_refresh_token() {
    let lab = lab().await;
    connect(&lab).await;
    let up = lab.upstream;
    let port = lab.provider.port;
    lab.proxy_task.abort();
    let _ = lab.proxy_task.await;
    drop(lab.console);

    let config_path = temp_dir("boopie-oauth-reload").join("trust.json");
    std::fs::write(&config_path, config_json(port, up, CLIENT_ID)).expect("config");
    let mut opts = OpenOpts::new(ORIGIN, "127.0.0.1:9");
    opts.notifier = Some(Arc::clone(&lab.push) as Arc<dyn Notifier>);
    opts.config_path = Some(config_path.clone());
    let config = TrustConfig::load(&config_path).expect("load");
    let console = Console::open(config, &lab.state, &lab.creds, opts).expect("console");
    assert!(console.oauth_apps()[0].connection.is_some());

    console.reload("test").expect("same config");
    assert!(
        console.oauth_apps()[0].connection.is_some(),
        "an unchanged app keeps its token"
    );

    std::fs::write(&config_path, config_json(port, up, "another-client")).expect("config");
    console.reload("test").expect("changed client");
    assert!(
        console.oauth_apps()[0].connection.is_none() && !stored(&lab.state).contains(REFRESH_1),
        "a token is not sent to a client it was not issued to"
    );
    let calls = lab.provider.calls();
    let err = console
        .oauth_access("mailbox", &lab.session)
        .await
        .expect_err("not connected");
    assert!(err.contains("not connected"), "{err}");
    assert_eq!(lab.provider.calls(), calls, "the provider was not called");
    let lines = audit_lines(&lab.state);
    let disconnects = events(&lines, "oauth_disconnect");
    assert_eq!(disconnects.last().expect("dropped")["by"], "reload");
    assert!(!audit_text(&lab.state).contains(REFRESH_1));
}
