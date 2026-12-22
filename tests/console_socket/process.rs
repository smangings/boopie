//! Exercise kernel credentials across real process boundaries, not mocked PIDs.
use super::*;
use aac_broker::console::ProcessIssuer;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use tokio::time::timeout;

fn bound(lab: &Lab, args: &[&str]) -> Command {
    let mut cmd = boopie(&["run", "--bind-process"], &[]);
    cmd.args(args)
        .env("BOOPIE_RUN_SOCKET", lab.dir.join("run/control"))
        .env("BOOPIE_MACHINE_KEY_FILE", lab.dir.join("machine"))
        .env("BOOPIE_PROXY_URL", "http://127.0.0.1:1")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("All_Proxy", "http://127.0.0.1:1");
    cmd
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_preflight_scope_and_spawn_errors_never_fall_back() {
    let lab = lab("proc");
    let setup = setup(
        &lab,
        TrustConfig::load(&lab.dir.join("trust.json")).expect("config"),
    )
    .await;
    let path = lab.dir.join("run/control");
    let direct = ["--services", "up", "--", "echo", "launched"];
    let out = bound(&lab, &direct).output().expect("offline");
    assert!(!out.status.success() && out.stdout.is_empty());
    let dir = lab.dir.join("run");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).expect("shared");
    assert!(ProcessIssuer::bind(&path).is_err());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("private");
    std::os::unix::fs::symlink(&dir, lab.dir.join("link")).expect("link");
    assert!(ProcessIssuer::bind(&lab.dir.join("link/control")).is_err());
    let issuer = ProcessIssuer::bind(&path).expect("bind");
    assert!(ProcessIssuer::bind(&path).is_err());
    let server = tokio::spawn(issuer.serve(setup.console.clone()));
    let mut surfaces = String::new();
    for flags in [
        &["--secret", "NAME"][..],
        &["--bundle", "name"],
        &["--shell", "sh"],
        &["--git-host", "api.example.com"],
        &["--bind-process"],
        &["--attached", "generic"],
    ] {
        let out = bound(&lab, flags).args(direct).output().expect("invalid");
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
    for (var, value) in [
        ("BOOPIE_SESSION", ""),
        ("BOOPIE_SESSION_FILE", "/missing"),
        ("BOOPIE_RUN_UID", "invalid"),
    ] {
        let out = bound(&lab, &direct)
            .env(var, value)
            .output()
            .expect("invalid");
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
    }
    let out = boopie(&["exec", "--bind-process", "--", "true"], &[])
        .output()
        .expect("exec");
    assert_eq!(out.status.code(), Some(2));
    for args in [&["--services", "other", "--", "true"][..], &["--", "true"]] {
        let out = bound(&lab, args).output().expect("scope");
        assert_eq!(out.status.code(), Some(5));
        surfaces.push_str(&String::from_utf8_lossy(&out.stderr));
    }
    assert!(setup.console.sessions().0.is_empty() && setup.console.sessions().1.is_empty());
    let out = bound(&lab, &["--services", "up", "--", "/missing-command"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(127));
    assert!(setup.console.sessions().1[0].stopped);
    surfaces.push_str(&String::from_utf8_lossy(&out.stderr));
    let state = lab.dir.join("state");
    surfaces.push_str(&std::fs::read_to_string(state.join("audit.log")).expect("audit"));
    check_surfaces(&surfaces, &setup.key, &state);
    server.abort();
    setup.server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_console_connect_and_signal_teardown_keep_process_logs_clean() {
    use rustix::process::{Pid, Signal, kill_process};
    let lab = lab("tls");
    let config = lab.dir.join("trust.json");
    let raw = std::fs::read_to_string(&config)
        .expect("fixture")
        .replacen('{', "{\"intercept_https\":true,", 1)
        .replace("always", "never");
    write_private(&config, &raw);
    let setup = setup(&lab, TrustConfig::load(&config).expect("config")).await;
    setup.server.abort();
    let _ = setup.server.await;
    drop(setup.console);
    let path = lab.dir.join("run/control");
    let mut cmd = boopie(&[], &lab.env);
    cmd.env("BOOPIE_RUN_SOCKET", &path);
    let service = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()
        .expect("console");
    let pid = |p: &tokio::process::Child| Pid::from_raw(p.id().expect("id") as i32).expect("pid");
    let state = lab.dir.join("state");
    let script = r#"
import os, socket, ssl
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect(os.environ['BOOPIE_PROXY_SOCKET'])
s.sendall(b'CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n')
assert s.recv(4096).startswith(b'HTTP/1.1 200 ')
with ssl.create_default_context().wrap_socket(s, server_hostname='api.example.com') as tls:
    tls.sendall(b'GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n')
    assert tls.recv(4096).startswith(b'HTTP/1.1 403 ')
print(os.environ['BOOPIE_PROXY_SOCKET'], flush=True)
input()
"#;
    let run = async {
        while !path.exists() || !state.join("proxy-ca.pem").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut cmd = bound(&lab, &["--services", "up", "--", "python3", "-c", script]);
        cmd.env("BOOPIE_PROXY_CA_FILE", state.join("proxy-ca.pem"))
            .stdin(Stdio::piped());
        let mut child = tokio::process::Command::from(cmd)
            .kill_on_drop(true)
            .spawn()
            .expect("run");
        let _input = child.stdin.take();
        let mut local = String::new();
        assert!(
            BufReader::new(child.stdout.take().expect("stdout"))
                .read_line(&mut local)
                .await
                .expect("ready")
                > 0
        );
        kill_process(pid(&child), Signal::TERM).expect("terminate supervisor");
        let out = child.wait_with_output().await.expect("run exit");
        assert_eq!(out.status.code(), Some(143));
        assert!(!Path::new(local.trim()).exists());
        kill_process(pid(&service), Signal::TERM).expect("stop console");
        let logs = service.wait_with_output().await.expect("console exit");
        assert!(logs.status.success() && !path.exists());
        let mut surfaces = String::from_utf8_lossy(&out.stderr).into_owned();
        for bytes in [logs.stderr, logs.stdout] {
            surfaces.push_str(&String::from_utf8_lossy(&bytes));
        }
        surfaces.push_str(&std::fs::read_to_string(state.join("audit.log")).expect("audit"));
        assert!(surfaces.contains("session_end") && surfaces.contains("proxy_deny"));
        check_surfaces(&surfaces, &setup.key, &state);
    };
    timeout(Duration::from_secs(20), run)
        .await
        .expect("bounded shutdown");
}

// Print the environment for the parent test's leak scan. Attempt a call
// from a fork and an unrelated run before using our own socket.
const CLIENT: &str = r#"
import http.client, os, socket, sys
path = os.environ['BOOPIE_PROXY_SOCKET']
host = sys.argv[1]
assert not any(n.lower().endswith('_proxy') or n.startswith('BOOPIE_') and n != 'BOOPIE_PROXY_SOCKET' for n in os.environ)
def call(sock, method, extra=''):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(6)
        s.connect(sock)
        s.sendall(f'{method} http://{host}/items HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n'.encode())
        response = http.client.HTTPResponse(s)
        response.begin()
        print(response.status, response.read(), flush=True)
        return response.status

def refused(sock):
    try: call(sock, 'POST')
    except (BrokenPipeError, ConnectionResetError, http.client.RemoteDisconnected): return
    raise AssertionError('unexpected reply')

pid = os.fork()
if pid == 0:
    refused(path)
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
print(path, flush=True)
other = input()
refused(other)
assert call(path, 'GET', 'Proxy-Authorization: Basic invalid\r\n') == 400
assert call(path, 'GET') == 200
assert call(path, 'POST') == 403
print(dict(os.environ), flush=True)
"#;

async fn exercise() {
    let lab = lab("bound");
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let host = upstream.local_addr().expect("addr").to_string();
    let config = serde_json::json!({"vaults":[{"name":"agents","run_services":["up"],"services":[{
        "name":"up","host":host,"scheme":"http","permission":"always",
        "rules":[{"name":"writes","methods":["POST"],"path":"/*","action":"approval"}],
        "credential":{"header":"authorization","prefix":"Bearer ","value_file":"up.token"}
    }]}]});
    let mut setup = setup(
        &lab,
        TrustConfig::parse(config.to_string().as_bytes()).expect("config"),
    )
    .await;
    let console = &setup.console;
    let dir = lab.dir.join("run");
    let issuer = ProcessIssuer::bind(&dir.join("control")).expect("issuer");
    let server = tokio::spawn(issuer.serve(console.clone()));
    let launch = |script: &str, clean: bool| {
        let mut cmd = bound(&lab, &[]);
        if clean {
            cmd.arg("--no-inherit-env");
        }
        let file = lab.dir.join(if clean { "second.py" } else { "first.py" });
        write_private(&file, script);
        cmd.args(["--", "python3"])
            .arg(file)
            .arg(&host)
            .stdin(Stdio::piped());
        tokio::process::Command::from(cmd)
            .kill_on_drop(true)
            .spawn()
            .expect("launch")
    };
    let mut first = launch(CLIENT, false);
    let mut stdout = BufReader::new(first.stdout.take().expect("stdout"));
    let mut path = String::new();
    assert!(stdout.read_line(&mut path).await.expect("path") > 0);
    let path = Path::new(path.trim());
    assert_eq!(
        std::fs::metadata(path.parent().expect("dir"))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let id = console.sessions().0[0].id.clone();
    let mut second = launch(
        "import os; print(os.environ['BOOPIE_PROXY_SOCKET'],flush=True); input()",
        true,
    );
    let mut other = String::new();
    BufReader::new(second.stdout.take().expect("stdout"))
        .read_line(&mut other)
        .await
        .expect("path");
    assert_ne!(Path::new(other.trim()), path);
    let other_id = console
        .sessions()
        .0
        .into_iter()
        .find(|s| s.id != id)
        .expect("other run")
        .id;
    let mut targets = vec![path.to_owned()];
    for entry in std::fs::read_dir(&dir).expect("issuer directory") {
        let entry = entry.expect("entry");
        if entry.file_name() != "control" {
            targets.push(entry.path());
        }
    }
    assert_eq!(targets.len(), 3);
    for target in targets {
        let mut stream = UnixStream::connect(target).await.expect("copied path");
        let _ = stream
            .write_all(
                format!("POST http://{host}/items HTTP/1.1\r\nHost: {host}\r\nX-Pid: 1\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply).await;
        assert!(reply.is_empty());
    }
    assert!(setup.pushes.try_recv().is_err());
    first
        .stdin
        .take()
        .expect("stdin")
        .write_all(other.as_bytes())
        .await
        .expect("continue");
    let (mut up, _) = upstream.accept().await.expect("one allowed call");
    let mut sent = String::new();
    let mut reader = BufReader::new(&mut up);
    while !sent.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut sent).await.expect("header") > 0);
    }
    assert!(
        sent.starts_with("GET /items ") && sent.contains(CREDENTIAL) && !sent.contains(&setup.key)
    );
    assert!(!sent.to_ascii_lowercase().contains("proxy-authorization"));
    up.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await
        .expect("reply");
    let push = setup.pushes.recv().await.expect("approval");
    let mut surfaces = format!("{push:?}");
    let link = push
        .click
        .as_deref()
        .expect("link")
        .strip_prefix(ORIGIN)
        .expect("origin");
    let pending = link.rsplit('/').next().expect("id");
    assert_eq!(console.approval(pending).expect("pending").session_id, id);
    surfaces.push_str(&page(console, link, None, StatusCode::OK).await);
    console.deny(pending, "approver@example.com").expect("deny");
    stdout.read_to_string(&mut surfaces).await.expect("output");
    let out = first.wait_with_output().await.expect("exit");
    assert!(out.status.success());
    surfaces.push_str(&String::from_utf8_lossy(&out.stderr));
    assert!(console.session(&id).expect("ended").stopped && !path.exists());
    assert!(console.session(&other_id).expect("unaffected").open);
    console.stop_session(&other_id, "operator").expect("stop");
    let _hold_open = second.stdin.take();
    let out = second.wait_with_output().await.expect("stop child");
    assert!(!out.status.success() && !Path::new(other.trim()).exists());
    surfaces.push_str(&String::from_utf8_lossy(&out.stderr));
    assert!(setup.pushes.try_recv().is_err());
    assert!(
        timeout(Duration::from_millis(50), upstream.accept())
            .await
            .is_err()
    );
    let state = lab.dir.join("state");
    for file in ["audit.log", "sessions.json", "machines.json"] {
        surfaces.push_str(&std::fs::read_to_string(state.join(file)).expect("state"));
    }
    check_surfaces(&surfaces, &setup.key, &state);
    assert_eq!(std::fs::read_dir(dir).expect("directory").count(), 1);
    server.abort();
    setup.server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_process_isolates_both_hops_and_preserves_policy() {
    timeout(Duration::from_secs(20), exercise())
        .await
        .expect("bounded run");
}
