//! Real CLI, TLS issuer, gated admin router and a capturing notifier.
use super::*;
use aac_broker::console::{Console, Issuer, OpenOpts, TrustConfig, router};
use aac_broker::push::{Notifier, Push};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use std::sync::Arc;
use tokio::sync::mpsc;
use tower::ServiceExt;

#[cfg(target_os = "linux")]
#[path = "process.rs"]
mod process;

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

struct Setup {
    console: Arc<Console>,
    pushes: mpsc::UnboundedReceiver<Push>,
    server: tokio::task::JoinHandle<()>,
    url: String,
    key: String,
}

async fn setup(lab: &Lab, config: TrustConfig) -> Setup {
    let state = lab.dir.join("state");
    let (tx, pushes) = mpsc::unbounded_channel();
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
    Setup {
        console,
        pushes,
        server,
        url,
        key: key.into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_window_via_cli_and_phone_without_a_service_call() {
    let lab = lab("request-window");
    let config = TrustConfig::parse(br#"{"vaults":[{"name":"agents","services":[{"name":"example-api","host":"api.example.com","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"approval","tools":[{"name":"read","methods":["GET","HEAD"],"path":"/v1/items","permission":"approval"}]}]}]}"#).expect("config");
    let (tx, mut pushes) = mpsc::unbounded_channel();
    let mut opts = OpenOpts::new(ORIGIN, "proxy");
    opts.notifier = Some(Arc::new(Capture(tx)));
    opts.approval_wait = Duration::from_secs(3);
    let state = lab.dir.join("state");
    let console = Console::open(config, &state, &lab.dir.join("creds"), opts).expect("console");
    let (id, token) = console
        .create_session_with_token(
            "agent",
            "approver@example.com",
            "agents",
            &["example-api".into()],
            1,
        )
        .expect("session");
    // No credential should be needed to request or check access.
    std::fs::remove_file(lab.dir.join("creds/up.token")).expect("remove");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(aac_broker::console::serve_proxy(console.clone(), listener));
    let cli = |args: &[&str]| {
        let mut command = boopie(args, &[]);
        command
            .env("BOOPIE_PROXY_URL", format!("http://{addr}"))
            .env("BOOPIE_SESSION", token.as_str());
        command
    };
    let check = || {
        let out = cli(&["check", "GET", "http://api.example.com/v1/items"])
            .output()
            .expect("check");
        assert!(out.status.success());
        assert_quiet(&out);
        serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("report")["outcome"].clone()
    };
    let reason = "Review <inventory> & reconcile";
    let args = [
        "request",
        "--service",
        "example-api",
        "--tool",
        "read",
        "--for",
        "30m",
        "--reason",
        reason,
    ];
    assert_eq!(check(), "approval");
    let before = std::fs::read(state.join("sessions.json")).expect("sessions");
    for action in ["deny", "approve"] {
        let child = cli(&args).spawn().expect("request");
        let push = tokio::time::timeout(Duration::from_secs(3), pushes.recv())
            .await
            .expect("prompt")
            .expect("push");
        let path = push
            .click
            .as_ref()
            .expect("link")
            .strip_prefix(ORIGIN)
            .expect("console");
        let html = page(&console, path, None, StatusCode::OK).await;
        assert!(html.contains("Review &lt;inventory&gt; &amp; reconcile"));
        assert!(
            html.contains("30 minutes")
                && html.contains("this tool only")
                && html.contains("example-api (tool read)")
        );
        assert!(!html.contains("remember") && !html.contains("Approve once"));
        let csrf = between(&html, "name=\"csrf\" value=\"", "\"");
        let form = if action == "approve" {
            format!("csrf={csrf}&mode=requested")
        } else {
            format!("csrf={csrf}")
        };
        let endpoint = format!("{path}/{action}");
        page(
            &console,
            &endpoint,
            Some(form.clone()),
            StatusCode::SEE_OTHER,
        )
        .await;
        page(&console, &endpoint, Some(form), StatusCode::FORBIDDEN).await;
        let out = child.wait_with_output().expect("result");
        let done = page(&console, path, None, StatusCode::OK).await;
        let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
        let public = format!(
            "{push:?}{done}{audit}{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!public.contains("inventory") && !audit.contains("proxy_forward"));
        for sentinel in [CREDENTIAL, token.as_str()] {
            assert!(!html.contains(sentinel) && !public.contains(sentinel));
        }
        if action == "deny" {
            assert_eq!(out.status.code(), Some(5));
            assert!(String::from_utf8_lossy(&out.stderr).contains("denied"));
            assert_eq!(check(), "approval");
        } else {
            assert!(out.status.success());
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("expiry");
            assert_eq!(report["until_unix"], console.windows()[0].until_unix);
            assert_eq!(check(), "allow");
        }
    }
    console
        .revoke_window(
            &id,
            &aac_broker::console::Target {
                service: "example-api".into(),
                tool: Some("read".into()),
            },
            "approver@example.com",
        )
        .expect("revoke");
    assert_eq!(check(), "approval");
    assert_eq!(
        before,
        std::fs::read(state.join("sessions.json")).expect("sessions")
    );
    for invalid in ["0m", "121m", "1.5m", "1h", "+1m", token.as_str()] {
        let mut bad = args;
        bad[6] = invalid;
        let out = cli(&bad).output().expect("invalid");
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(token.as_str()));
    }
    assert!(pushes.try_recv().is_err());
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_over_tls_and_keep_the_previous_file_on_failure() {
    let lab = lab("issuer");
    let config = TrustConfig::load(&lab.dir.join("trust.json")).expect("config");
    let Setup {
        console,
        mut pushes,
        server,
        url,
        key,
    } = setup(&lab, config).await;
    let key = key.as_str();
    let state = lab.dir.join("state");
    let ca = lab.dir.join("issuer.pem");
    let machine = lab.dir.join("machine");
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

#[tokio::test]
async fn local_run_errors_never_reach_the_secret_relay_or_issuer() {
    let lab = lab("run-preflight");
    let config = TrustConfig::load(&lab.dir.join("trust.json")).expect("config");
    let mut setup = setup(&lab, config).await;
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("relay");
    let addr = relay.local_addr().expect("address");
    let identity = lab.dir.join("identity");
    let pairing = format!(
        "{}_{}",
        ap_client::Psk::generate().to_hex(),
        "ef".repeat(32)
    );
    write_private(&identity, &pairing);
    let command = |flag: &str, value: &str| {
        let mut cmd = boopie(&["run", "--services", "up", flag, value, "--", "true"], &[]);
        cmd.env("BOOPIE_ISSUER_URL", &setup.url)
            .env("BOOPIE_ISSUER_CA_FILE", lab.dir.join("issuer.pem"))
            .env("BOOPIE_MACHINE_KEY_FILE", lab.dir.join("machine"))
            .env("BOOPIE_PROXY_URL", "http://127.0.0.1:1")
            .env("BOOPIE_IDENTITY_FILE", &identity)
            .env("BOOPIE_RELAY_URL", format!("wss://{addr}"));
        tokio::process::Command::from(cmd)
    };
    // A socket passed as stdin could already be connected outside the new
    // namespace. This is a deterministic setup failure even on capable hosts.
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("pair");
    let marker = lab.dir.join("started");
    let mut socket_input = boopie(
        &["run", "--enforce", "--secret", "NAME", "--", "touch"],
        &[],
    );
    socket_input
        .arg(&marker)
        .stdin(std::os::fd::OwnedFd::from(socket))
        .env("BOOPIE_ISSUER_URL", &setup.url)
        .env("BOOPIE_ISSUER_CA_FILE", lab.dir.join("issuer.pem"))
        .env("BOOPIE_MACHINE_KEY_FILE", lab.dir.join("machine"))
        .env("BOOPIE_PROXY_URL", "http://127.0.0.1:1")
        .env("BOOPIE_IDENTITY_FILE", &identity)
        .env("BOOPIE_RELAY_URL", format!("wss://{addr}"));
    let mut missing_key = command("--secret", "NAME");
    missing_key.env_remove("BOOPIE_MACHINE_KEY_FILE");
    let mut bad_key = command("--bundle", "build");
    bad_key.env("BOOPIE_MACHINE_KEY_FILE", &identity);
    let mut bad_issuer = command("--secret", "NAME");
    bad_issuer.env("BOOPIE_ISSUER_URL", "http://127.0.0.1:1");
    let mut bad_ca = command("--bundle", "build");
    bad_ca.env("BOOPIE_PROXY_CA_FILE", lab.dir.join("missing.pem"));
    for (mut cmd, code, reason) in [
        (
            command("--secret", "ALL_PROXY=NAME"),
            2,
            "reserved variable",
        ),
        (tokio::process::Command::from(socket_input), 2, "--enforce"),
        (missing_key, 2, "set BOOPIE_MACHINE_KEY_FILE"),
        (bad_key, 1, "private machine key file"),
        (bad_issuer, 2, "HTTPS origin"),
        (bad_ca, 2, "public PEM bundle"),
    ] {
        // No relay connection means the broker cannot prompt or release.
        let out = tokio::select! {
            biased;
            _ = relay.accept() => panic!("contacted the secret relay before preflight"),
            out = cmd.kill_on_drop(true).output() => out.expect("preflight"),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("preflight hung"),
        };
        assert_eq!(out.status.code(), Some(code));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(reason) && !err.contains(&pairing) && !err.contains(&setup.key));
        assert!(out.stdout.is_empty());
    }
    assert!(!marker.exists());
    assert!(setup.pushes.try_recv().is_err());
    let (open, closed) = setup.console.sessions();
    assert!(open.is_empty() && closed.is_empty());
    setup.server.abort();
}

#[tokio::test]
async fn interrupt_during_issuance_skips_launch_and_ends_the_session() {
    use rustix::process::{Pid, Signal, kill_process};
    use tokio::net::{TcpListener, TcpStream};

    let lab = lab("run-interrupt");
    let config = TrustConfig::load(&lab.dir.join("trust.json")).expect("config");
    let setup = setup(&lab, config).await;
    // Hold the first TLS connection until the parent has received INT.
    // The client must finish that request, then make a second one to end it.
    let gate = TcpListener::bind("127.0.0.1:0").await.expect("gate");
    let addr = gate.local_addr().expect("address");
    let mut cmd = boopie(&["run", "--services", "up", "--", "echo", "launched"], &[]);
    cmd.env("BOOPIE_ISSUER_URL", format!("https://{addr}"))
        .env("BOOPIE_ISSUER_CA_FILE", lab.dir.join("issuer.pem"))
        .env("BOOPIE_MACHINE_KEY_FILE", lab.dir.join("machine"))
        .env("BOOPIE_PROXY_URL", "http://127.0.0.1:1");
    let child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()
        .expect("run");
    let pid = Pid::from_raw(child.id().expect("pid") as i32).expect("pid");
    let exchange = async {
        for first in [true, false] {
            let (mut client, _) = gate.accept().await.expect("connect");
            if first {
                kill_process(pid, Signal::INT).expect("interrupt");
            }
            let mut issuer =
                TcpStream::connect(setup.url.strip_prefix("https://").expect("issuer address"))
                    .await
                    .expect("issuer");
            // Either peer can reset on close after the HTTP response. Check
            // the completed exchange via the client status and server state.
            let _ = tokio::io::copy_bidirectional(&mut client, &mut issuer).await;
        }
        child.wait_with_output().await.expect("exit")
    };
    let out = tokio::time::timeout(Duration::from_secs(8), exchange)
        .await
        .expect("finish issuance and self-end");
    assert_eq!(out.status.code(), Some(130));
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
    let (open, closed) = setup.console.sessions();
    assert!(open.is_empty() && closed.len() == 1 && closed[0].stopped);
    setup.server.abort();
}

// Keep stdin open so the shell waits in a builtin, not an external sleep
// that would delay a trap. The address line is the readiness handshake.
async fn check_run_signals(
    mut cmd: Command,
    case: &str,
    console: &Console,
    pushes: &mut mpsc::UnboundedReceiver<Push>,
) {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group};
    use std::os::unix::process::CommandExt;
    use tokio::io::{AsyncBufReadExt, BufReader};

    let script = r#"
        request() {
            reply=$(curl -q -sS -i --max-time 5 http://api.example.com/cleanup) || exit 90
            case "$reply" in *approval_denied*) exit "$1";; *) exit 91;; esac
        }
        case "$1" in
            interrupt) trap 'request 7' INT;;
            graceful) trap 'request 0' TERM;;
            ignore) trap '' TERM;;
        esac
        echo "${HTTP_PROXY##*@}"
        read -r unused
        exit 92
    "#;
    cmd.process_group(0)
        .stdin(Stdio::piped())
        .args(["--", "sh", "-c", script, "sh", case]);
    let mut child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()
        .expect("run");
    let stdin = child.stdin.take().expect("hold input open");
    let mut output = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let addr = output.next_line().await.expect("ready").expect("address");
    assert!(addr.starts_with("127.0.0.1:"));
    let sessions = console.sessions().0;
    assert_eq!(sessions.len(), 1);
    let pid = Pid::from_raw(child.id().expect("pid") as i32).expect("pid");
    let start = Instant::now();
    if case == "interrupt" {
        kill_process_group(pid, Signal::INT).expect("terminal interrupt");
        // A shell can defer the trap if INT lands just as it enters read.
        // EOF wakes the builtin without sending a second signal.
        drop(stdin);
    } else {
        kill_process(pid, Signal::TERM).expect("terminate parent");
    }
    let expected = match case {
        "interrupt" | "graceful" => {
            let push = tokio::select! {
                push = pushes.recv() => push.expect("request after signal"),
                status = child.wait() => panic!("{case}: command exited before cleanup request: {status:?}"),
            };
            let link = push.click.expect("approval link");
            let id = link.rsplit('/').next().expect("approval id");
            assert_eq!(
                console.approval(id).expect("pending").session_id,
                sessions[0].id
            );
            console.deny(id, "approver@example.com").expect("deny");
            if case == "interrupt" { 7 } else { 0 }
        }
        _ => 143,
    };
    let status = child.wait().await.expect("reap");
    assert_eq!(status.code(), Some(expected), "{case}");
    if case == "ignore" {
        assert!(start.elapsed() >= Duration::from_secs(2));
    }
    assert!(std::net::TcpStream::connect(addr).is_err());
    assert!(console.session(&sessions[0].id).expect("session").stopped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_keeps_the_token_out_of_the_child_and_ends_on_every_exit() {
    check_command_session(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Linux unprivileged user/network namespaces, seccomp, Python 3 and curl"]
async fn enforced_command_session() {
    check_command_session(true).await;
}

#[test]
fn enforce_never_reuses_a_session_or_falls_back_to_secret_only() {
    let token = "ba".repeat(32);
    for existing in [false, true] {
        let mut cmd = boopie(
            &[
                "run",
                "--enforce",
                "--secret",
                "DEMO",
                "--",
                "echo",
                "started",
            ],
            &[],
        );
        if existing {
            cmd.env("BOOPIE_PROXY_URL", "http://127.0.0.1:1")
                .env("BOOPIE_SESSION", &token);
        }
        let out = cmd.output().expect("rejected mode");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty() && err.contains("--enforce") && !err.contains(&token));
    }
}

fn check_network_boundary(cmd: Command, proxy: &str, lab: &Lab) {
    // The host console listener really is reachable here. The same address
    // must not work from either the child or its exec'd descendant.
    let host = proxy.strip_prefix("http://").expect("proxy");
    let port = host.split_once(':').expect("port").1;
    assert!(std::net::TcpStream::connect(host).is_ok());
    let probe = r#"
import os, socket, sys
assert not os.path.exists('/proc/self/fd/9')
status = dict(line.strip().split(':', 1) for line in open('/proc/self/status'))
assert all(int(status[k], 16) == 0 for k in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb'))
assert int(status['NoNewPrivs']) == 1
if len(sys.argv) == 2:
    assert os.environ['HTTP_PROXY'].startswith('http://boopie:')
    for name in ('BOOPIE_SESSION', 'BOOPIE_MACHINE_KEY_FILE', 'BOOPIE_ISSUER_URL', 'BOOPIE_ISSUER_CA_FILE', 'BOOPIE_PROXY_URL', 'ALL_PROXY', 'NO_PROXY', 'No_Proxy'):
        assert name not in os.environ
os.environ.clear()
def blocked(operation):
    try: operation()
    except OSError: return
    raise AssertionError('unexpected direct access')
for host in ('127.0.0.2', '192.0.2.1'):
    blocked(lambda: socket.create_connection((host, int(sys.argv[1])), timeout=1))
blocked(lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM))
blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'test', ('127.0.0.1', 53)))
blocked(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
blocked(lambda: socket.socket().listen())
if len(sys.argv) == 2:
    pid = os.fork()
    if not pid: os.execv(sys.executable, [sys.executable, '-I', '-S', *sys.argv, 'descendant'])
    assert os.waitpid(pid, 0)[1] == 0
"#;
    let script = lab.dir.join("probe.py");
    write_private(&script, probe);
    // Run through a shell only to leave a non-CLOEXEC descriptor open.
    let mut outer = Command::new("/bin/sh");
    outer
        .env_clear()
        .envs(cmd.get_envs().filter_map(|(k, v)| v.map(|v| (k, v))))
        .args(["-c", "exec 9</dev/null; exec \"$@\"", "sh"])
        .arg(cmd.get_program())
        .args(cmd.get_args())
        .args(["--", "python3", "-I", "-S"])
        .arg(script)
        .arg(port);
    let out = outer.output().expect("network probe");
    assert!(out.status.success(), "network probe failed: {}", out.status);
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

async fn check_command_session(enforce: bool) {
    use rustix::process::{Pid, Signal, kill_process};
    let lab = lab("run-issuer");
    let config = TrustConfig::parse(br#"{"intercept_https":true,"vaults":[{"name":"agents","run_services":["up"],"services":[{"name":"up","host":"api.example.com","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"approval"}]}]}"#).expect("config");
    let Setup {
        console,
        mut pushes,
        mut server,
        url,
        key,
    } = setup(&lab, config).await;
    // A different loopback address prevents an accidental port collision
    // between the host fixture and an isolated listener.
    let bind = if enforce {
        "127.0.0.2:0"
    } else {
        "127.0.0.1:0"
    };
    let listener = tokio::net::TcpListener::bind(bind).await.expect("proxy");
    let proxy = format!("http://{}", listener.local_addr().expect("address"));
    let proxy_task = tokio::spawn(aac_broker::console::serve_proxy(console.clone(), listener));
    let state = lab.dir.join("state");
    let command = |args: &[&str]| {
        let mut cmd = boopie(&["run"], &[]);
        if enforce {
            cmd.arg("--enforce");
        }
        cmd.args(args)
            .env("BOOPIE_ISSUER_URL", &url)
            .env("BOOPIE_ISSUER_CA_FILE", lab.dir.join("issuer.pem"))
            .env("BOOPIE_MACHINE_KEY_FILE", lab.dir.join("machine"))
            .env("BOOPIE_PROXY_URL", &proxy)
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("No_Proxy", "*")
            .env("NO_PROXY", "*");
        cmd
    };
    for (name, value) in [
        ("BOOPIE_SESSION", "bad"),
        ("BOOPIE_SESSION_FILE", "/missing"),
        ("BOOPIE_SESSION", &"a".repeat(64)),
    ] {
        let out = command(&["--services", "up", "--", "true"])
            .env(name, value)
            .output()
            .expect("invalid session");
        assert_eq!(out.status.code(), Some(2));
    }
    for (selection, code) in [("up,", 2), ("missing", 5)] {
        let out = command(&["--services", selection, "--", "true"])
            .output()
            .expect("invalid scope");
        assert_eq!(out.status.code(), Some(code));
    }
    assert!(console.sessions().0.is_empty() && console.sessions().1.is_empty());
    if enforce {
        check_network_boundary(command(&[]), &proxy, &lab);
        assert!(console.sessions().0.is_empty());
    }
    let mut surfaces = String::new();
    let mut passwords = Vec::new();
    let mut child_envs = String::new();
    for (args, code) in [
        (&["--", "sh", "-c", "exit 9"][..], 9),
        (&["--", "sh", "-c", "kill -TERM $$"], 143),
        (&["--", "/missing-command"], 127),
    ] {
        let out = command(args).output().expect("run");
        assert_eq!(out.status.code(), Some(code));
        surfaces.push_str(&String::from_utf8_lossy(&out.stderr));
        assert!(console.sessions().0.is_empty());
    }
    for case in ["interrupt", "graceful", "default", "ignore"] {
        tokio::time::timeout(
            Duration::from_secs(8),
            check_run_signals(command(&[]), case, &console, &mut pushes),
        )
        .await
        .unwrap_or_else(|_| panic!("{case}: signal handling timed out"));
    }
    for case in ["http", "https", "signal", "offline"] {
        let scheme = if case == "https" { "https" } else { "http" };
        let mut cmd = command(&[]);
        if case == "https" {
            cmd.args(["--services", "up", "--no-inherit-env"])
                .env("BOOPIE_PROXY_CA_FILE", state.join("proxy-ca.pem"));
        }
        let script = r#"set -eu
            test -z "${BOOPIE_SESSION+x}${BOOPIE_SESSION_FILE+x}${BOOPIE_MACHINE_KEY_FILE+x}${BOOPIE_PROXY_URL+x}${BOOPIE_ISSUER_URL+x}${ALL_PROXY+x}${NO_PROXY+x}${No_Proxy+x}"
            test "$HTTP_PROXY" = "$http_proxy"
            if [ "$1" = http ]; then test -z "${HTTPS_PROXY+x}${https_proxy+x}"; fi
            env
            exec curl -q -sS -i --max-time 10 "$1://api.example.com/items""#;
        let child = cmd
            .args(["--", "sh", "-c", script, "sh", scheme])
            .spawn()
            .expect("run");
        let push = tokio::time::timeout(Duration::from_secs(8), pushes.recv())
            .await
            .expect("approval prompt")
            .expect("push");
        surfaces.push_str(&format!("{push:?}"));
        let id = push
            .click
            .expect("link")
            .rsplit('/')
            .next()
            .expect("id")
            .to_owned();
        let approval = console.approval(&id).expect("pending");
        assert_eq!(approval.service, "up");
        surfaces.push_str(&page(&console, &format!("/approvals/{id}"), None, StatusCode::OK).await);
        if case == "offline" {
            // Loss of the issuer must not keep the adapter alive or change
            // the child's exit status. The server deadline still applies.
            server.abort();
            let _ = (&mut server).await;
        }
        if case == "signal" {
            kill_process(Pid::from_child(&child), Signal::TERM).expect("signal parent");
        } else {
            console.deny(&id, "approver@example.com").expect("deny");
        }
        let out = child.wait_with_output().expect("wait");
        assert_eq!(
            out.status.code(),
            Some(if case == "signal" { 143 } else { 0 })
        );
        let stdout = String::from_utf8(out.stdout).expect("child environment");
        if case != "signal" {
            assert!(stdout.contains("approval_denied"));
        }
        let local = between(&stdout, "HTTP_PROXY=http://boopie:", "\n");
        let (password, addr) = local.split_once('@').expect("auth");
        assert_eq!(password.len(), 64);
        assert!(addr.starts_with("127.0.0.1:"));
        assert!(std::net::TcpStream::connect(addr).is_err());
        let session = console.session(&approval.session_id).expect("session");
        if case == "offline" {
            assert!(session.open);
            assert!(String::from_utf8_lossy(&out.stderr).contains("could not confirm session end"));
        } else {
            assert!(session.stopped);
        }
        passwords.push(password.to_owned());
        child_envs.push_str(&stdout);
        surfaces.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    assert_eq!(console.sessions().1.len(), 10 + usize::from(enforce));
    assert_eq!(console.sessions().0.len(), 1);
    surfaces.push_str(&std::fs::read_to_string(state.join("audit.log")).expect("audit"));
    for password in passwords {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let encoded = STANDARD.encode(format!("boopie:{password}"));
        assert!(!surfaces.contains(&password) && !surfaces.contains(&encoded));
    }
    surfaces.push_str(&child_envs);
    check_surfaces(&surfaces, &key, &state);
    proxy_task.abort();
}

fn check_surfaces(surfaces: &str, key: &str, state: &Path) {
    use sha2::{Digest, Sha256};
    assert!(!surfaces.contains(key) && !surfaces.contains(CREDENTIAL));
    // Compare every possible printed bearer to the persisted hashes without
    // adding a token-reveal path for tests.
    let rows: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state.join("sessions.json")).expect("state"))
            .expect("json");
    for candidate in surfaces
        .as_bytes()
        .windows(64)
        .filter(|s| s.iter().all(u8::is_ascii_hexdigit))
    {
        let hash = hex::encode(Sha256::digest(candidate));
        assert!(
            rows["sessions"]
                .as_array()
                .expect("rows")
                .iter()
                .all(|s| s["token_hash"] != hash)
        );
    }
}
