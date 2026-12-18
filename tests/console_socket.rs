//! The console binds its own admin socket when no supervisor passes one in
//! (`BOOPIE_SOCKET`), as in a container, and `boopie healthcheck` probes it.

use std::io::Write;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[path = "console_socket/issuance.rs"]
mod issuance;
#[path = "console_socket/polling.rs"]
mod polling;

const CREDENTIAL: &str = "console-socket-credential-canary";

fn temp_dir(name: &str) -> PathBuf {
    let mut random = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
    let dir = std::env::temp_dir()
        .join("aac-broker-tests")
        .join(format!("{name}-{}", hex::encode(random)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    dir
}

fn write_private(path: &Path, text: &str) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("file");
    writeln!(file, "{text}").expect("write");
}

struct Lab {
    dir: PathBuf,
    socket: PathBuf,
    env: Vec<(String, String)>,
}

fn lab(name: &str) -> Lab {
    let dir = temp_dir(name);
    let state = dir.join("state");
    let creds = dir.join("creds");
    let run = dir.join("run");
    for d in [&state, &creds, &run] {
        std::fs::create_dir(d).expect("dir");
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    write_private(&creds.join("up.token"), CREDENTIAL);
    let config = dir.join("trust.json");
    std::fs::write(
        &config,
        r#"{"vaults":[{"name":"agents","services":[{"name":"up","host":"api.example.com","scheme":"https","credential":{"header":"authorization","prefix":"Bearer ","value_file":"up.token"},"permission":"always"}]}]}"#,
    )
    .expect("trust");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let socket = run.join("web.sock");
    let env = vec![
        ("BOOPIE_ORIGIN", "https://boopie.example.com".to_string()),
        ("BOOPIE_PROXY_BIND", format!("127.0.0.1:{port}")),
        ("BOOPIE_CONFIG", config.display().to_string()),
        ("STATE_DIRECTORY", state.display().to_string()),
        ("CREDENTIALS_DIRECTORY", creds.display().to_string()),
        ("BOOPIE_SOCKET", socket.display().to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    Lab { dir, socket, env }
}

fn boopie(args: &[&str], env: &[(String, String)]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_boopie"));
    cmd.args(args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        cmd.env(key, value);
    }
    cmd
}

fn stop(mut child: Child) -> Output {
    let _ = child.kill();
    child.wait_with_output().expect("wait")
}

fn wait_for_socket(path: &Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("boopie exited early: {status}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("boopie did not bind its socket");
}

fn assert_quiet(out: &Output) {
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains(CREDENTIAL),
            "a credential was printed: {text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_and_exec_set_up_authenticated_https_for_curl() {
    use aac_broker::console::{Console, OpenOpts, TrustConfig, serve_proxy};
    let lab = lab("console-https");
    let config = TrustConfig::parse(br#"{"intercept_https":true,"vaults":[{"name":"agents","services":[{"name":"up","host":"api.example.com","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"never"}]}]}"#).expect("config");
    let state = lab.dir.join("state");
    let console = Console::open(
        config,
        &state,
        &lab.dir.join("creds"),
        OpenOpts::new("https://example.com", "proxy"),
    )
    .expect("console");
    let (_, token) = console
        .create_session_with_token("agent", "a@example.com", "agents", &["up".into()], 1)
        .expect("session");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(serve_proxy(console, listener));
    for mode in ["exec", "run"] {
        let script = r#"set -eu
            test "$HTTPS_PROXY" = "$https_proxy"
            test "$SSL_CERT_FILE" = "$REQUESTS_CA_BUNDLE"
            test "$SSL_CERT_FILE" = "$NODE_EXTRA_CA_CERTS"
            test "$SSL_CERT_FILE" = "$CURL_CA_BUNDLE"
            case "$HTTPS_PROXY" in *"$BOOPIE_SESSION"*) exit 1;; esac
            exec curl -q -sS --max-time 5 --suppress-connect-headers -i https://api.example.com/"#;
        let mut cmd = boopie(&[mode], &[]);
        if mode == "exec" {
            cmd.arg("--no-inherit-env");
        }
        let out = cmd
            .args(["--", "sh", "-c", script])
            .env("BOOPIE_PROXY_URL", format!("http://{addr}"))
            .env("BOOPIE_SESSION", token.as_str())
            .env("BOOPIE_PROXY_CA_FILE", state.join("proxy-ca.pem"))
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .output()
            .expect("command");
        assert_quiet(&out);
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(token.as_str()));
        }
        assert!(
            out.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let reply = String::from_utf8(out.stdout).expect("reply");
        assert!(
            reply.starts_with("HTTP/1.1 403 ") && reply.contains("permission is never"),
            "{reply}"
        );
    }
}

#[test]
fn binds_boopie_socket_and_answers_the_healthcheck() {
    let lab = lab("console-socket");
    let mut server = boopie(&[], &lab.env).spawn().expect("start boopie");
    wait_for_socket(&lab.socket, &mut server);
    let mode = std::fs::symlink_metadata(&lab.socket)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "default BOOPIE_SOCKET_MODE");

    let socket_only = [(
        "BOOPIE_SOCKET".to_string(),
        lab.socket.display().to_string(),
    )];
    let health = boopie(&["healthcheck"], &socket_only)
        .output()
        .expect("healthcheck");
    assert_eq!(health.status.code(), Some(0), "{health:?}");
    assert_quiet(&health);

    // A second console on the same path refuses to take over the live socket.
    let second = boopie(&[], &lab.env).output().expect("second");
    assert_eq!(second.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("BOOPIE_SOCKET: already in use"),
        "{second:?}"
    );
    assert_quiet(&second);

    let out = stop(server);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("listening on"),
        "{out:?}"
    );
    assert_quiet(&out);

    // Nothing listens any more: the probe fails.
    let down = boopie(&["healthcheck"], &socket_only)
        .output()
        .expect("healthcheck");
    assert_eq!(down.status.code(), Some(1), "{down:?}");
    let _ = std::fs::remove_dir_all(&lab.dir);
}

#[test]
fn without_a_socket_or_with_a_loose_mode_it_refuses_to_start() {
    let lab = lab("console-no-socket");
    let without: Vec<(String, String)> = lab
        .env
        .iter()
        .filter(|(k, _)| k != "BOOPIE_SOCKET")
        .cloned()
        .collect();
    let out = boopie(&[], &without).output().expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("BOOPIE_SOCKET is not set"), "{stderr}");
    assert!(stderr.contains("never opens a TCP admin port"), "{stderr}");

    let mut loose = lab.env.clone();
    loose.push(("BOOPIE_SOCKET_MODE".into(), "0777".into()));
    let out = boopie(&[], &loose).output().expect("run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("BOOPIE_SOCKET_MODE must be"), "{stderr}");
    assert!(
        !lab.socket.exists(),
        "a socket was bound with a refused mode"
    );

    let relative = vec![("BOOPIE_SOCKET".to_string(), "web.sock".to_string())];
    let out = boopie(&["healthcheck"], &relative).output().expect("run");
    assert_eq!(out.status.code(), Some(1));
    let out = boopie(&["healthcheck"], &[]).output().expect("run");
    assert_eq!(out.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&lab.dir);
}
