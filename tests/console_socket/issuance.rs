//! Real CLI, TLS issuer, gated admin router and a capturing notifier.
use super::*;
use aac_broker::console::{Console, Issuer, OpenOpts, TrustConfig, router};
use aac_broker::push::{Notifier, Push};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use std::sync::Arc;
use tokio::sync::mpsc;
use tower::ServiceExt;

const ORIGIN: &str = "https://example.com";
struct Capture(mpsc::UnboundedSender<Push>);
impl Notifier for Capture {
    fn send(&self, push: Push) {
        self.0.send(push).expect("push");
    }
}

async fn page(
    console: &Arc<Console>,
    path: &str,
    form: Option<String>,
    expected: StatusCode,
) -> String {
    let req = Request::builder()
        .method(if form.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header("x-approver-email", "approver@example.com")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(bytes::Bytes::from(form.unwrap_or_default())))
        .expect("page");
    let res = router(console.clone())
        .oneshot(req)
        .await
        .expect("response");
    assert_eq!(res.status(), expected);
    assert_eq!(res.headers()["cache-control"], "no-store");
    String::from_utf8(
        res.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("html")
}

fn between<'a>(html: &'a str, left: &str, right: &str) -> &'a str {
    html.split_once(left)
        .expect("start")
        .1
        .split_once(right)
        .expect("end")
        .0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_over_tls_and_keep_the_previous_file_on_failure() {
    let lab = lab("issuer");
    let state = lab.dir.join("state");
    let config = TrustConfig::load(&lab.dir.join("trust.json")).expect("config");
    let (tx, mut pushes) = mpsc::unbounded_channel();
    let mut opts = OpenOpts::new(ORIGIN, "proxy");
    opts.notifier = Some(Arc::new(Capture(tx)));
    let console = Console::open(config, &state, &lab.dir.join("creds"), opts).expect("console");
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("certificate");
    let pem = cert.cert.pem();
    let ca = lab.dir.join("issuer.pem");
    write_private(&ca, &pem);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let url = format!("https://{}", listener.local_addr().expect("address"));
    let issuer = Issuer::new(
        listener,
        pem.as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )
    .expect("issuer");
    let server = tokio::spawn(issuer.serve(console.clone()));

    let html = page(&console, "/machines", None, StatusCode::OK).await;
    let csrf = between(&html, "name=\"csrf\" value=\"", "\"");
    let form = format!("csrf={csrf}&name=build&service=agents/up&hours=2");
    let reveal = page(&console, "/machines", Some(form.clone()), StatusCode::OK).await;
    let key = between(&reveal, "<code>", "</code>");
    let replay = page(&console, "/machines", Some(form), StatusCode::FORBIDDEN).await;
    assert!(!replay.contains(key));
    let machine = lab.dir.join("machine");
    write_private(&machine, key);
    let session = lab.dir.join("session");
    write_private(&session, "previous");
    let command = |args: &[&str]| {
        let mut cmd = boopie(args, &[]);
        cmd.env("BOOPIE_ISSUER_URL", &url)
            .env("BOOPIE_ISSUER_CA_FILE", &ca)
            .env("BOOPIE_SESSION_FILE", &session)
            .env("HTTPS_PROXY", "http://127.0.0.1:1");
        cmd
    };
    let create = |service: &str| {
        let mut cmd = command(&["sessions", "create", "--hours", "2", "--service", service]);
        cmd.env("BOOPIE_MACHINE_KEY_FILE", &machine);
        cmd
    };
    let mut untrusted = create("up");
    untrusted.env_remove("BOOPIE_ISSUER_CA_FILE");
    for mut cmd in [untrusted, create("missing")] {
        let out = cmd.output().expect("refused command");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty() && !String::from_utf8_lossy(&out.stderr).contains(key));
        assert_eq!(std::fs::read(&session).expect("prior"), b"previous\n");
    }
    let out = create("up").output().expect("machine create");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
    let machine_token = aac_broker::run::read_session(&session).expect("machine token");
    let mut public = page(&console, "/machines", None, StatusCode::OK).await;
    for action in ["deny", "approve"] {
        let child = command(&["connect"]).spawn().expect("connect");
        let push = tokio::time::timeout(Duration::from_secs(10), pushes.recv())
            .await
            .expect("prompt")
            .expect("push");
        public.push_str(&format!("{push:?}"));
        let path = push
            .click
            .as_deref()
            .expect("click")
            .strip_prefix(ORIGIN)
            .expect("origin");
        let html = page(&console, path, None, StatusCode::OK).await;
        let code = between(&html, "<strong>", "</strong>");
        let target = format!("{path}/{action}");
        let form = html
            .split_once(&format!("action=\"{target}\""))
            .expect("form")
            .1;
        let csrf = between(form, "name=\"csrf\" value=\"", "\"");
        let body = format!("csrf={csrf}&service=agents/up&hours=1");
        public.push_str(&html);
        public.push_str(&page(&console, &target, Some(body), StatusCode::SEE_OTHER).await);
        let out = child.wait_with_output().expect("client");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8(out.stderr).expect("stderr");
        assert!(stderr.contains(code));
        public.push_str(&stderr);
        if action == "deny" {
            assert_eq!(out.status.code(), Some(5));
            assert_eq!(
                std::fs::read(&session).expect("unchanged"),
                machine_token.as_bytes()
            );
            assert_eq!(console.sessions().0.len(), 1);
        } else {
            assert!(out.status.success());
            assert_eq!(console.sessions().0.len(), 2);
        }
    }
    let token = aac_broker::run::read_session(&session).expect("approved token");
    assert!(token.as_str() != machine_token.as_str());
    for path in [session, state.join("machines.json")] {
        assert_eq!(
            std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    for file in ["audit.log", "sessions.json", "machines.json"] {
        public.push_str(&std::fs::read_to_string(state.join(file)).expect("state"));
    }
    for sensitive in [key, token.as_str(), machine_token.as_str(), CREDENTIAL] {
        assert!(!public.contains(sensitive));
    }
    server.abort();
    let _ = server.await;
}
