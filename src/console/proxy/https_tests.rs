//! Both TLS legs are real. Only the upstream client's DNS and test trust
//! store are substituted, so tests need neither external DNS nor port 443.
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_native_tls::{TlsConnector, native_tls};
use tokio_rustls::TlsAcceptor;

use super::{Authority, serve};
use crate::console::{Console, OpenOpts, TrustConfig};
use crate::push::Recorder;
use crate::testutil::{temp_dir, write_private};

const HOST: &str = "api.example.com";
const SECRET: &str = "injected-value-canary";
const CONFIG: &str = r#"{"intercept_https":true,"vaults":[
 {"name":"lab","services":[
 {"name":"api","host":"api.example.com:443","scheme":"https","credential":{"header":"x-api-key","value_file":"key"},"permission":"always",
 "rules":[{"name":"blocked","path":"/admin/*","action":"block"},
 {"name":"once","path":"/limited","action":"rate_limit","window_secs":86400,"max_requests":1},
 {"name":"writes","methods":["POST"],"path":"/*","action":"approval"}]},
 {"name":"excluded","host":"excluded.example.com","scheme":"https","credential":{"header":"x-api-key","value_file":"key"},"permission":"always"},
 {"name":"plain","host":"plain.example.com","scheme":"http","credential":{"header":"x-api-key","value_file":"key"},"permission":"always"}]},
 {"name":"other","services":[{"name":"other","host":"other.example.com","scheme":"https","credential":{"header":"x-api-key","value_file":"key"},"permission":"always"}]}]}"#;

struct Lab {
    console: Arc<Console>,
    proxy: SocketAddr,
    state: PathBuf,
    token: String,
    id: String,
    upstream: TcpListener,
    tls: TlsAcceptor,
    push: Arc<Recorder>,
}

impl Lab {
    async fn new(config: &str, trusted: bool) -> Self {
        let state = temp_dir("https-proxy");
        let creds = temp_dir("https-creds");
        write_private(&creds.join("key"), SECRET.as_bytes());
        let mut opts = OpenOpts::new("https://example.com", "proxy");
        let push = Arc::new(Recorder::default());
        opts.notifier = Some(push.clone());
        let path = state.join("trust.json");
        std::fs::write(&path, config).expect("config");
        opts.config_path = Some(path);
        let mut console = Console::open(
            TrustConfig::parse(config.as_bytes()).expect("parse"),
            &state,
            &creds,
            opts,
        )
        .expect("open");
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
        let dir = temp_dir("https-upstream");
        let state_dir = crate::safe_file::open_dir(&dir).expect("dir");
        // Sign after restart and verify against the originally distributed PEM.
        drop(Authority::open(&state_dir).expect("upstream CA"));
        let pem = std::fs::read(dir.join("proxy-ca.pem")).expect("pem");
        let ca = Authority::open(&state_dir).expect("reopen upstream CA");
        let tls = TlsAcceptor::from(ca.leaf(HOST).expect("leaf"));
        let mut http = reqwest::Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .timeout(std::time::Duration::from_secs(5))
            .resolve(HOST, upstream.local_addr().expect("addr"));
        if trusted {
            http = http.add_root_certificate(reqwest::Certificate::from_pem(&pem).expect("root"));
        }
        Arc::get_mut(&mut console).expect("unique").http = http.build().expect("HTTP");
        let (id, token) = console
            .create_session_with_token(
                "agent",
                "a@example.com",
                "lab",
                &["api".into(), "plain".into()],
                1,
            )
            .expect("session");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
        let proxy = listener.local_addr().expect("addr");
        tokio::spawn(serve(console.clone(), listener));
        Self {
            console,
            proxy,
            state,
            token: token.to_string(),
            id,
            upstream,
            tls,
            push,
        }
    }

    async fn connect(&self) -> TcpStream {
        let mut stream = TcpStream::connect(self.proxy).await.expect("TCP");
        let head = format!(
            "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\nProxy-Authorization: Bearer {}\r\n\r\n",
            self.token
        );
        stream.write_all(head.as_bytes()).await.expect("CONNECT");
        let expected = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        let mut reply = vec![0; expected.len()];
        stream.read_exact(&mut reply).await.expect("reply");
        assert_eq!(reply, expected);
        stream
    }

    fn connector(&self) -> TlsConnector {
        let pem = std::fs::read(self.state.join("proxy-ca.pem")).expect("public CA");
        native_tls::TlsConnector::builder()
            .disable_built_in_roots(true)
            .add_root_certificate(native_tls::Certificate::from_pem(&pem).expect("CA"))
            .build()
            .expect("connector")
            .into()
    }

    async fn call(&self, request: &str) -> String {
        let stream = self.connect().await;
        let tls = self.connector().connect(HOST, stream).await.expect("TLS");
        send(tls, request).await
    }

    async fn no_upstream(&self) {
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), self.upstream.accept())
                .await
                .is_err()
        );
    }
}

async fn send(mut tls: tokio_native_tls::TlsStream<TcpStream>, request: &str) -> String {
    tls.write_all(request.as_bytes()).await.expect("request");
    let mut reply = String::new();
    tls.read_to_string(&mut reply).await.expect("response");
    reply
}

#[tokio::test]
async fn tls_injects_scrubs_and_charges_only_the_inner_request() {
    let lab = Lab::new(CONFIG, true).await;
    let upstream = async {
        let (stream, _) = lab.upstream.accept().await.expect("upstream");
        let mut tls = lab.tls.accept(stream).await.expect("upstream TLS");
        let bytes = super::read_headers(&mut tls)
            .await
            .ok()
            .expect("upstream request");
        let request = String::from_utf8(bytes).expect("UTF-8");
        assert!(request.starts_with("GET /limited?q=1 HTTP/1.1"));
        assert!(request.contains(&format!("x-api-key: {SECRET}")));
        assert!(
            !request.contains(&lab.token)
                && !request.contains("proxy-authorization")
                && !request.contains("spoof")
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nx-echo: {SECRET}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SECRET}",
            SECRET.len()
        );
        tls.write_all(reply.as_bytes()).await.expect("echo");
        tls.shutdown().await.expect("close");
    };
    let request =
        "GET /%6cimited?q=1 HTTP/1.1\r\nHost: api.example.com\r\nx-api-key: spoof\r\n\r\n";
    let ((), reply) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(upstream, lab.call(request))
    })
    .await
    .expect("forward");
    assert!(reply.starts_with("HTTP/1.1 200 ") && reply.contains("[redacted]"));
    assert!(!reply.contains(SECRET) && !reply.contains(&lab.token));
    assert!(lab.call(request).await.starts_with("HTTP/1.1 429 "));
    let blocked = lab
        .call("GET /%61dmin/a HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
        .await;
    assert!(blocked.starts_with("HTTP/1.1 403 ") && blocked.contains("blocked by blocked"));
    let audit = std::fs::read_to_string(lab.state.join("audit.log")).expect("audit");
    assert!(!audit.contains(&lab.token) && !audit.contains(SECRET));
    lab.no_upstream().await;
}

#[tokio::test]
async fn git_smart_http_gets_basic_only_on_the_upstream_tls_leg() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let config = CONFIG.replace(
        r#""header":"x-api-key""#,
        r#""placement":"basic","user":"git""#,
    );
    let lab = Lab::new(&config, true).await;
    let encoded = STANDARD.encode(format!("git:{SECRET}"));
    let upstream = async {
        let (stream, _) = lab.upstream.accept().await.expect("upstream");
        let mut tls = lab.tls.accept(stream).await.expect("TLS");
        let head = super::read_headers(&mut tls).await.ok().expect("headers");
        let head = String::from_utf8(head).expect("headers");
        assert!(head.starts_with("GET /org/repo.git/info/refs?service=git-upload-pack HTTP/1.1"));
        assert!(head.contains(&format!("authorization: Basic {encoded}\r\n")));
        assert!(!head.contains(&lab.token) && !head.contains("proxy-authorization"));
        let body = "001e# service=git-upload-pack\n00000000";
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-git-upload-pack-advertisement\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tls.write_all(reply.as_bytes()).await.expect("advertise");
        tls.shutdown().await.expect("close");
    };
    // Use the real adapter and Git here. The CLI integration tests separately
    // exercise helper dispatch, which needs the installed binary as argv[0].
    let ca = lab.state.join("proxy-ca.pem");
    let env = crate::run::ChildEnv {
        profile: None,
        proxy: Some(format!("http://{}", lab.proxy)),
        session: Some(zeroize::Zeroizing::new(lab.token.clone())),
        secrets: Vec::new(),
        inherit_env: false,
    };
    let git = tokio::task::spawn_blocking(move || {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(temp_dir("git-client"))
            .args(["ls-remote", "git@api.example.com:org/repo.git"]);
        crate::run::prepare(&mut cmd, &env);
        let _adapter =
            crate::run::prepare_with_ca(&mut cmd, &env, Some(HOST), &ca).expect("adapter");
        cmd.output().expect("Git")
    });
    let ((), output) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(upstream, git)
    })
    .await
    .expect("forward");
    let output = output.expect("client");
    assert!(output.status.success());
    let audit = std::fs::read(lab.state.join("audit.log")).expect("audit");
    for bytes in [output.stdout, output.stderr, audit] {
        for marker in [SECRET, &encoded, &lab.token] {
            assert!(!String::from_utf8_lossy(&bytes).contains(marker));
        }
    }
}

#[tokio::test]
async fn api_placeholder_is_replaced_only_after_approval_and_never_published() {
    let config = CONFIG.replace(
        r#""header":"x-api-key""#,
        r#""header":"authorization","prefix":"Bearer ""#,
    );
    let mut lab = Lab::new(&config, true).await;
    // Capture exactly what the listener would log on either connection.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    lab.proxy = listener.local_addr().expect("address");
    let handle = || async {
        let (stream, _) = listener.accept().await.expect("accept");
        super::handle(&lab.console, stream)
            .await
            .err()
            .map(|err| super::log_line(&err))
            .unwrap_or_default()
    };
    let request = "POST /graphql HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: token boopie-placeholder\r\nContent-Length: 0\r\n\r\n";
    let approve = async {
        let pending = super::tests::waiting_approval(&lab.console).await;
        let page =
            super::tests::admin_page(&lab.console, &format!("/approvals/{}", pending.id)).await;
        lab.console
            .decide_approval(&pending.id, "a@example.com", true)
            .expect("approve");
        page
    };
    let upstream = async {
        let (stream, _) = lab.upstream.accept().await.expect("upstream");
        let mut tls = lab.tls.accept(stream).await.expect("upstream TLS");
        let bytes = super::read_headers(&mut tls).await.ok().expect("request");
        let headers = String::from_utf8(bytes).expect("headers");
        assert_eq!(headers.matches("authorization:").count(), 1);
        assert!(headers.contains(&format!("authorization: Bearer {SECRET}")));
        assert!(!headers.contains("boopie-placeholder") && !headers.contains(&lab.token));
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SECRET}",
            SECRET.len()
        );
        tls.write_all(reply.as_bytes()).await.expect("echo");
        tls.shutdown().await.expect("close");
    };
    let (page, (), reply, log) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(approve, upstream, lab.call(request), handle())
    })
    .await
    .expect("forward");
    assert!(reply.starts_with("HTTP/1.1 200 ") && reply.contains("[redacted]"));
    let blocked = request.replace("/graphql", "/admin/blocked");
    let (denied, denial_log) = tokio::join!(lab.call(&blocked), handle());
    assert!(denied.starts_with("HTTP/1.1 403 "));
    let audit = std::fs::read_to_string(lab.state.join("audit.log")).expect("audit");
    let pushes = lab.push.take();
    assert!(!pushes.is_empty());
    for text in [
        page,
        reply,
        denied,
        log,
        denial_log,
        audit,
        format!("{pushes:?}"),
    ] {
        for marker in [SECRET, &lab.token, "boopie-placeholder"] {
            assert!(!text.contains(marker), "private header escaped");
        }
    }
    lab.no_upstream().await;
}

#[tokio::test]
async fn intercepted_spend_counts_only_the_inner_response() {
    let mut config: serde_json::Value = serde_json::from_str(CONFIG).expect("config");
    let api = &mut config["vaults"][0]["services"][0];
    api["spend"] = serde_json::json!({"shared":{"tokens":2}});
    api["rules"] = serde_json::json!([]);
    let lab = Lab::new(&config.to_string(), true).await;
    let upstream = async {
        let (stream, _) = lab.upstream.accept().await.expect("upstream");
        let mut tls = lab.tls.accept(stream).await.expect("TLS");
        let bytes = super::read_headers(&mut tls).await.ok().expect("headers");
        let body = bytes[super::header_end(&bytes).expect("header end")..].to_vec();
        super::read_body(&mut tls, body, Some(2))
            .await
            .expect("body");
        let data = r#"{"usage":{"input_tokens":1,"output_tokens":1}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
            data.len()
        );
        tls.write_all(response.as_bytes()).await.expect("reply");
        tls.shutdown().await.expect("shutdown");
    };
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let ((), reply) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(upstream, lab.call(&request))
    })
    .await
    .expect("forward");
    assert!(reply.starts_with("HTTP/1.1 200 "));
    assert!(lab.console.session(&lab.id).expect("session").stopped);
    let audit = std::fs::read_to_string(lab.state.join("audit.log")).expect("audit");
    assert_eq!(audit.matches("spend_alert").count(), 1);
    assert!(!audit.contains(&lab.token) && !audit.contains(SECRET));
}

#[tokio::test]
async fn connect_cannot_reach_an_included_mcp_only_service() {
    let mut config: serde_json::Value = serde_json::from_str(CONFIG).expect("config");
    let service = &mut config["vaults"][0]["services"][0];
    service["mcp_path"] = "/rpc".into();
    service["permission"] = "never".into();
    service["tools"] = serde_json::json!([{
        "name":"lookup", "path":"/rpc", "methods":["POST"], "permission":"always"
    }]);
    let lab = Lab::new(&config.to_string(), true).await;
    let head = format!(
        "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\nProxy-Authorization: Bearer {}\r\n\r\n",
        lab.token
    );
    let reply = super::tests::raw(lab.proxy, &head).await;
    assert!(reply.starts_with("HTTP/1.1 403 "));
    lab.no_upstream().await;
}

#[tokio::test]
async fn connect_requires_one_live_bearer_and_an_included_https_service() {
    let lab = Lab::new(CONFIG, true).await;
    let good = format!("Proxy-Authorization: Bearer {}\r\n", lab.token);
    for (authority, auth, status) in [
        ("other.example.com:443", good.clone(), 403),
        ("unknown.example.com:443", good.clone(), 403),
        ("excluded.example.com:443", good.clone(), 403),
        ("plain.example.com:443", good.clone(), 403),
        ("api.example.com:80", good.clone(), 400),
        ("api.example.com:80:443", good.clone(), 400),
        ("api.example.com:443", String::new(), 407),
        (
            "api.example.com:443",
            format!("Proxy-Authorization: Bearer {}\r\n", "0".repeat(64)),
            407,
        ),
        (
            "api.example.com:443",
            format!("X-Boopie-Session: {}\r\n", lab.token),
            400,
        ),
        ("api.example.com:443", good.repeat(2), 400),
        (
            "api.example.com:443",
            format!("{good}Content-Length: 1\r\n"),
            400,
        ),
        (
            "api.example.com:443",
            format!("{good}Host: other.example.com\r\n"),
            400,
        ),
    ] {
        let head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth}\r\n");
        let reply = super::tests::raw(lab.proxy, &head).await;
        assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")));
        assert!(!reply.contains(&lab.token));
    }
    for (version, host) in [
        ("1.0", ""),
        ("1.0", "Host: api.example.com:443\r\n"),
        ("1.1", ""),
    ] {
        let head = format!("CONNECT {HOST}:443 HTTP/{version}\r\n{host}{good}\r\n");
        let reply = super::tests::raw(lab.proxy, &head).await;
        assert!(reply.starts_with("HTTP/1.1 400 "));
    }
    let (other, token) = lab
        .console
        .create_session_with_token("second", "b@example.com", "lab", &["api".into()], 1)
        .expect("session");
    let head = format!(
        "CONNECT unknown.example.com:443 HTTP/1.1\r\nHost: unknown.example.com:443\r\nProxy-Authorization: Bearer {}\r\n\r\n",
        token.as_str()
    );
    assert!(
        super::tests::raw(lab.proxy, &head)
            .await
            .starts_with("HTTP/1.1 403 ")
    );
    let audit = std::fs::read_to_string(lab.state.join("audit.log")).expect("audit");
    assert!(
        audit.contains("CONNECT") && !audit.contains(&lab.token) && !audit.contains(token.as_str())
    );
    assert!(!audit.contains("unknown.example.com"));
    let denied: Vec<serde_json::Value> = audit
        .lines()
        .map(|l| serde_json::from_str(l).expect("row"))
        .filter(|r: &serde_json::Value| r["method"] == "CONNECT" && r["event"] == "proxy_deny")
        .collect();
    for id in [&lab.id, &other] {
        assert!(
            denied
                .iter()
                .any(|r| r["session"] == *id && r["vault"] == "lab")
        );
    }
    let disabled = Lab::new(&CONFIG.replace("\"intercept_https\":true,", ""), true).await;
    let request = format!(
        "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}\r\nProxy-Authorization: Bearer {}\r\n\r\n",
        disabled.token
    );
    assert!(
        super::tests::raw(disabled.proxy, &request)
            .await
            .starts_with("HTTP/1.1 400 ")
    );
    assert!(!disabled.state.join("proxy-ca.key").exists());
    lab.no_upstream().await;
}

#[tokio::test]
async fn tls_binds_sni_host_session_and_origin_form() {
    let lab = Lab::new(&CONFIG.replace("api.example.com:443", HOST), true).await;
    assert!(
        lab.connector()
            .connect("other.example.com", lab.connect().await)
            .await
            .is_err()
    );
    for request in [
        "GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.example.com:80\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.example.com\r\nHost: api.example.com\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: Bearer override\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Boopie-Session: override\r\n\r\n",
        "GET /%2e%2e/admin HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET http://other.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET /r/other.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET /.boopie/v1/session HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        &format!("GET /?token={} HTTP/1.1\r\nHost: {HOST}\r\n\r\n", lab.token),
        &format!(
            "GET / HTTP/1.1\r\nHost: {HOST}\r\nX-Custom: {}\r\n\r\n",
            lab.token.to_ascii_uppercase()
        ),
        &format!(
            "GET / HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {}\r\n\r\n",
            lab.token
        ),
    ] {
        let reply = lab.call(request).await;
        assert!(reply.starts_with("HTTP/1.1 400 ") && !reply.contains(&lab.token));
    }
    let waiting_for_hello = lab.connect().await;
    let tls = lab
        .connector()
        .connect(HOST, lab.connect().await)
        .await
        .expect("TLS");
    lab.console
        .stop_session(&lab.id, "a@example.com")
        .expect("stop");
    assert!(
        lab.connector()
            .connect(HOST, waiting_for_hello)
            .await
            .is_err()
    );
    assert!(
        send(tls, "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
            .await
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_upstream().await;
}

#[tokio::test]
async fn a_held_call_cannot_downgrade_after_reload() {
    let lab = Lab::new(CONFIG, true).await;
    let reload = async {
        let pending = super::tests::waiting_approval(&lab.console).await;
        assert_eq!(pending.body_len, 3);
        std::fs::write(
            lab.state.join("trust.json"),
            CONFIG.replace("\"https\"", "\"http\""),
        )
        .expect("config");
        lab.console.reload("operator").expect("reload");
        lab.console
            .decide_approval(&pending.id, "a@example.com", true)
            .expect("approve");
    };
    let (_, reply) = tokio::join!(
        reload,
        lab.call("POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 3\r\n\r\nabc")
    );
    assert!(reply.starts_with("HTTP/1.1 403 "));
    lab.no_upstream().await;
}

#[tokio::test]
async fn untrusted_upstream_receives_no_request() {
    let lab = Lab::new(CONFIG, false).await;
    let upstream = async {
        let (stream, _) = lab.upstream.accept().await.expect("upstream");
        assert!(lab.tls.accept(stream).await.is_err());
    };
    let (_, reply) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            upstream,
            lab.call("GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        )
    })
    .await
    .expect("TLS failure");
    assert!(reply.starts_with("HTTP/1.1 502 ") && !reply.contains(SECRET));
}

#[test]
fn ca_is_private_stable_and_not_replaced_on_error() {
    let path = temp_dir("proxy-ca");
    let dir = crate::safe_file::open_dir(&path).expect("state");
    let ca = Authority::open(&dir).expect("create");
    let leaf = ca.leaf(HOST).expect("leaf");
    assert!(Arc::ptr_eq(&leaf, &ca.leaf(HOST).expect("cached")));
    let key = path.join("proxy-ca.key");
    let pem = path.join("proxy-ca.pem");
    let cert = std::fs::read(&pem).expect("pem");
    assert_eq!(
        std::fs::metadata(&key).expect("key").permissions().mode() & 0o777,
        0o600
    );
    assert!(Authority::open(&dir).is_ok());
    assert_eq!(std::fs::read(&pem).expect("restart"), cert);
    assert_eq!(std::fs::read_dir(&path).expect("list").count(), 2);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("mode");
    assert!(Authority::open(&dir).is_err());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("mode");
    std::fs::write(
        &key,
        rcgen::KeyPair::generate().expect("key").serialized_der(),
    )
    .expect("mismatch");
    assert!(Authority::open(&dir).is_err());
    std::fs::remove_file(&key).expect("remove");
    assert!(Authority::open(&dir).is_err());
    std::os::unix::fs::symlink(&pem, &key).expect("link");
    assert!(Authority::open(&dir).is_err());
}
