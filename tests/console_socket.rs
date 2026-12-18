//! The console binds its own admin socket when no supervisor passes one in
//! (`BOOPIE_SOCKET`), as in a container, and `boopie healthcheck` probes it.

use std::io::Write;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[path = "console_socket/git.rs"]
mod git;
#[path = "console_socket/issuance.rs"]
mod issuance;
#[path = "console_socket/polling.rs"]
mod polling;
#[path = "console_socket/secret_writer.rs"]
mod secret_writer;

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

async fn denied_https(lab: &Lab) -> (std::net::SocketAddr, zeroize::Zeroizing<String>) {
    let (addr, token, _, _) = denied_https_full(lab).await;
    (addr, token)
}

async fn denied_https_full(
    lab: &Lab,
) -> (
    std::net::SocketAddr,
    zeroize::Zeroizing<String>,
    std::sync::Arc<aac_broker::console::Console>,
    std::sync::Arc<aac_broker::push::Recorder>,
) {
    use aac_broker::console::{Console, OpenOpts, TrustConfig, serve_proxy};
    let config = TrustConfig::parse(br#"{"intercept_https":true,"vaults":[{"name":"agents","services":[{"name":"up","host":"api.example.com","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"never"}]}]}"#).expect("config");
    let state = lab.dir.join("state");
    let pushes = std::sync::Arc::new(aac_broker::push::Recorder::default());
    let mut opts = OpenOpts::new("https://example.com", "proxy");
    opts.notifier = Some(pushes.clone());
    let console = Console::open(config, &state, &lab.dir.join("creds"), opts).expect("console");
    let (_, token) = console
        .create_session_with_token("agent", "a@example.com", "agents", &["up".into()], 1)
        .expect("session");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(serve_proxy(console.clone(), listener));
    (addr, token, console, pushes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_and_exec_set_up_authenticated_https_for_curl() {
    let lab = lab("console-https");
    let (addr, token, console, pushes) = denied_https_full(&lab).await;
    let state = lab.dir.join("state");
    let audit = || std::fs::read_to_string(state.join("audit.log")).expect("audit");
    let before = audit();
    let install = boopie(&["attach", "generic"], &[])
        .env("HOME", &lab.dir)
        .env("BOOPIE_PROXY_URL", format!("http://{addr}"))
        .env("BOOPIE_PROXY_CA_FILE", state.join("proxy-ca.pem"))
        .env("BOOPIE_SESSION", token.as_str())
        .output()
        .expect("attach");
    assert!(install.status.success());
    assert_quiet(&install);
    for stream in [&install.stdout, &install.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(token.as_str()));
    }
    assert!(audit() == before);
    assert!(console.approvals().is_empty() && pushes.take().is_empty());
    for mode in ["exec", "run", "attached"] {
        let script = r#"set -eu
            test "$HTTPS_PROXY" = "$https_proxy"
            test "$SSL_CERT_FILE" = "$REQUESTS_CA_BUNDLE"
            test "$SSL_CERT_FILE" = "$NODE_EXTRA_CA_CERTS"
            test "$SSL_CERT_FILE" = "$CURL_CA_BUNDLE"
            case "$HTTPS_PROXY" in *"$BOOPIE_SESSION"*) exit 1;; esac
            exec curl -q -sS --max-time 5 --suppress-connect-headers -i https://api.example.com/"#;
        let mut cmd = if mode == "attached" {
            // No ambient CA: only the installed settings can enable HTTPS.
            let mut cmd = boopie(&["exec", "--attached", "generic"], &[]);
            cmd.env("HOME", &lab.dir);
            cmd
        } else {
            let mut cmd = boopie(&[mode], &[]);
            cmd.env("BOOPIE_PROXY_CA_FILE", state.join("proxy-ca.pem"));
            cmd
        };
        if mode != "run" {
            cmd.arg("--no-inherit-env");
        }
        let out = cmd
            .args(["--", "sh", "-c", script])
            .env("BOOPIE_PROXY_URL", format!("http://{addr}"))
            .env("BOOPIE_SESSION", token.as_str())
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
    let log = audit();
    assert!(!log.contains(token.as_str()) && !log.contains(CREDENTIAL));
    assert!(console.approvals().is_empty() && pushes.take().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_rewrites_only_the_selected_host_and_reaches_intercepted_policy() {
    let lab = lab("git-proxy");
    let (addr, token) = denied_https(&lab).await;
    let state = lab.dir.join("state");
    let command = |mode: &str| {
        let mut cmd = boopie(&[mode, "--git-host", "api.example.com"], &[]);
        cmd.current_dir(&lab.dir)
            .env("HOME", &lab.dir)
            .env("BOOPIE_PROXY_URL", format!("http://{addr}"))
            .env("BOOPIE_SESSION", token.as_str())
            .env("BOOPIE_PROXY_CA_FILE", state.join("proxy-ca.pem"))
            .env("NO_PROXY", "*")
            .env("GIT_SSL_NO_VERIFY", "1")
            .env("GIT_TRACE_CURL", "1")
            .env("GIT_CURL_VERBOSE", "1")
            .env("GH_DEBUG", "api");
        for key in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
        ] {
            cmd.env(key, CREDENTIAL);
        }
        cmd
    };
    for key in [
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_GLOBAL",
    ] {
        let out = command("run")
            .env(key, CREDENTIAL)
            .args(["--", "sh", "-c", "exit 99"])
            .output()
            .expect("conflict");
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(CREDENTIAL));
    }
    for mode in ["run", "exec"] {
        let mut cmd = command(mode);
        if mode == "exec" {
            cmd.env("GIT_CONFIG_PARAMETERS", CREDENTIAL)
                .arg("--no-inherit-env");
        }
        let script = r#"set -eu
            test "$GH_TOKEN" = boopie-placeholder
            test -z "${GH_ENTERPRISE_TOKEN+x}${GITHUB_TOKEN+x}${GITHUB_ENTERPRISE_TOKEN+x}"
            test -z "${GIT_SSL_NO_VERIFY+x}${GIT_TRACE_CURL+x}${GIT_CURL_VERBOSE+x}${GH_DEBUG+x}"
            test "$GIT_SSL_CAINFO" = "$SSL_CERT_FILE"
            test "$GIT_TERMINAL_PROMPT" = 0
            test "$GH_PROMPT_DISABLED" = 1
            test "$HTTPS_PROXY" = "$https_proxy"
            for remote in git@api.example.com:org/repo.git ssh://git@api.example.com/org/repo.git; do
                test "$(git ls-remote --get-url "$remote")" = https://api.example.com/org/repo.git
            done
            for remote in git@api.example.com.invalid:org/repo git@sub.api.example.com:org/repo \
                          ssh://git@api.example.com.invalid/org/repo ssh://git@api.example.com:22/org/repo; do
                test "$(git ls-remote --get-url "$remote")" = "$remote"
            done
            git config --list"#;
        let out = cmd
            .args(["--", "sh", "-c", script])
            .output()
            .expect("command");
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        let config = String::from_utf8(out.stdout).expect("config");
        assert!(
            !config.contains(CREDENTIAL)
                && !config.contains(token.as_str())
                && !config.contains("boopie:")
        );
    }
    let out = command("exec")
        .args(["--", "git", "ls-remote", "git@api.example.com:org/repo.git"])
        .output()
        .expect("Git");
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("403"));
    let audit = std::fs::read_to_string(state.join("audit.log")).expect("audit");
    assert!(audit.contains("proxy_deny") && audit.contains("/org/repo.git/info/refs"));
    for text in [&*error, &audit] {
        assert!(
            !text.contains(CREDENTIAL)
                && !text.contains(token.as_str())
                && !text.contains("boopie:")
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
fn kill_switch_cli_controls_a_separate_broker_and_survives_restart_and_import() {
    use aac_broker::{broker::Broker, config::Settings, push::Recorder, secrets};
    use ap_proxy_protocol::IdentityFingerprint;
    use std::sync::Arc;
    let mut lab = lab("switch");
    let shared = temp_dir("control");
    let admin = lab.dir.join("run/operator.sock");
    lab.env
        .push(("BOOPIE_ADMIN_SOCKET".into(), admin.display().to_string()));
    lab.env.push((
        "BOOPIE_CONTROL_DIRECTORY".into(),
        shared.display().to_string(),
    ));
    let start = || {
        let _ = std::fs::remove_file(&admin);
        let mut server = boopie(&[], &lab.env).spawn().expect("console");
        wait_for_socket(&admin, &mut server);
        server
    };
    let invoke = |args: &[&str]| boopie(args, &lab.env).output().expect("command");
    let switch = |action: &str| {
        let out = invoke(&["admin", "kill-switch", action, "-o", "json"]);
        assert_quiet(&out);
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("switch report")
    };
    let first = start();
    let created = invoke(&["admin", "sessions", "create", "agent", "agents", "up"]);
    let session: serde_json::Value = serde_json::from_slice(&created.stdout).expect("session");
    let token = session["token"].as_str().expect("token");
    let backup = lab.dir.join("backup");
    let file = backup.to_str().expect("path");
    assert!(invoke(&["state", "export", "--to", file]).status.success());
    let broker_state = temp_dir("broker-state");
    let broker = || {
        let mut settings = Settings::new("https://example.com");
        settings.control_directory = Some(shared.clone());
        let item = secrets::parse_items(format!(r#"{{"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37":{{"label":"example","fields":{{"password":"{CREDENTIAL}"}}}}}}"#).as_bytes()).expect("item");
        Broker::new(
            settings,
            item,
            Vec::new(),
            &IdentityFingerprint([1; 32]),
            &broker_state,
            Arc::new(Recorder::default()),
        )
        .expect("broker")
    };
    let b = broker();
    assert!(b.new_session());
    let report = switch("on");
    assert_eq!(report["shared"], true);
    assert_eq!(report["paused"], true);
    assert_eq!(switch("on"), report);
    assert!(!b.release_unless_psk_denied("agent", &mut || panic!("released")));
    drop(b);
    let logs = stop(first);
    assert!(invoke(&["state", "import", file]).status.success());
    let b = broker();
    assert!(!b.new_session());
    let second = start();
    assert_eq!(switch("status"), report);
    let denied = invoke(&["admin", "sessions", "create", "new", "agents", "up"]);
    assert!(!denied.status.success());
    assert_eq!(switch("off")["paused"], false);
    assert!(b.new_session());
    assert!(b.release_unless_psk_denied("agent", &mut || {}));
    let sessions = invoke(&["admin", "sessions", "list", "-o", "json"]);
    let rows: serde_json::Value = serde_json::from_slice(&sessions.stdout).expect("sessions");
    let logs2 = stop(second);
    assert_eq!(rows[0]["state"], "ended");
    for out in [logs, logs2, denied, sessions] {
        assert_quiet(&out);
        for stream in [out.stdout, out.stderr] {
            assert!(!String::from_utf8_lossy(&stream).contains(token));
        }
    }
    for path in [
        lab.dir.join("state/audit.log"),
        shared.join("kill-switch.json"),
        backup,
    ] {
        let text = std::fs::read_to_string(path).expect("state");
        assert!(!text.contains(token) && !text.contains(CREDENTIAL));
    }
}

#[test]
fn break_glass_configuration_and_bad_socket_input_are_not_logged() {
    use aac_broker::{
        admin_api::{ApprovalCode, Request},
        admin_cli,
    };
    let lab = lab("break-glass");
    let socket = lab.dir.join("run/operator.sock");
    let seed = data_encoding::BASE32_NOPAD.encode(&[42; 32]);
    let marker = "private-code-marker";
    let run = || {
        let mut cmd = boopie(&[], &lab.env);
        cmd.env("BOOPIE_ADMIN_SOCKET", &socket)
            .env("BOOPIE_BREAK_GLASS", "1");
        cmd
    };
    let mut public = String::new();
    write_private(
        &lab.dir.join("state/break-glass.json"),
        r#"{"used_step":0,"attempts":[]}"#,
    );
    write_private(&lab.dir.join("creds/break_glass_seed"), &format!("{seed}="));
    for output in [
        run().env("BOOPIE_BREAK_GLASS", marker).output(),
        run().env_remove("BOOPIE_ADMIN_SOCKET").output(),
        run().output(),
    ] {
        let output = output.expect("run");
        assert_eq!(output.status.code(), Some(1));
        public.push_str(&String::from_utf8_lossy(&output.stderr));
        public.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    write_private(&lab.dir.join("creds/break_glass_seed"), &seed);
    std::fs::remove_file(&socket).ok();
    let mut server = run().spawn().expect("start");
    wait_for_socket(&socket, &mut server);
    let request = Request::ApprovalBreakGlass {
        id: marker.into(),
        code: ApprovalCode(zeroize::Zeroizing::new(marker.into())),
    };
    let reply = admin_cli::call(&socket, &request);
    let output = stop(server);
    let reply = reply.expect("socket");
    assert!(!reply.ok);
    public.push_str(&format!("{reply:?}"));
    public.push_str(&String::from_utf8_lossy(&output.stderr));
    public.push_str(&String::from_utf8_lossy(&output.stdout));
    public.push_str(&std::fs::read_to_string(lab.dir.join("state/audit.log")).expect("audit"));
    assert!(public.contains("break_glass") && !public.contains(&seed) && !public.contains(marker));
}

#[test]
fn notifier_credentials_stay_out_of_startup_logs_pages_and_audit() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let mut lab = lab("console-notifiers");
    let names = "gotify,pushover,matrix,signal,email,webhook";
    lab.env.push(("BOOPIE_NOTIFIERS".into(), names.into()));
    for (name, data) in [
        (
            "gotify",
            r#"{"url":"https://example.com/message","token":"private-gotify"}"#,
        ),
        (
            "pushover",
            r#"{"url":"https://example.com/1/messages.json","token":"private-app","user":"private-user"}"#,
        ),
        (
            "matrix",
            r#"{"url":"https://example.com","token":"private-matrix","room":"!private-room"}"#,
        ),
        (
            "signal",
            r#"{"url":"https://example.com/v2/send","token":"private-signal","number":"+123","recipients":["+456"]}"#,
        ),
        (
            "email",
            r#"{"host":"example.com","port":465,"username":"private-login","password":"private-password","from":"private-from@example.com","to":"private-to@example.com"}"#,
        ),
        ("webhook", r#"{"url":"https://example.com/private-hook"}"#),
    ] {
        write_private(&lab.dir.join(format!("creds/{name}.json")), data);
    }
    let mut child = boopie(&[], &lab.env).spawn().expect("start");
    wait_for_socket(&lab.socket, &mut child);
    let mut socket = UnixStream::connect(&lab.socket).expect("admin");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    socket.write_all(b"GET / HTTP/1.1\r\nHost: boopie.example.com\r\nX-Approver-Email: approver@example.com\r\nConnection: close\r\n\r\n").expect("request");
    let mut page = String::new();
    let read = socket.read_to_string(&mut page);
    let output = stop(child);
    read.expect("page");
    assert!(page.starts_with("HTTP/1.1 200 "));
    let audit = std::fs::read_to_string(lab.dir.join("state").join(aac_broker::audit::AUDIT_FILE))
        .expect("audit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&names.replace(',', ", ")));
    for surface in [
        &*stderr,
        &String::from_utf8_lossy(&output.stdout),
        &audit,
        &page,
    ] {
        for marker in [
            CREDENTIAL,
            "private-gotify",
            "private-app",
            "private-user",
            "private-matrix",
            "private-room",
            "private-signal",
            "+123",
            "+456",
            "private-login",
            "private-password",
            "private-from",
            "private-to",
            "private-hook",
        ] {
            assert!(!surface.contains(marker));
        }
    }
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
