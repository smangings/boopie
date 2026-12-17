//! Both binaries verify the same raw stream without starting a service,
//! taking its lock or requiring any credentials.
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use aac_broker::audit::{AUDIT_FILE, AuditFile};
use serde_json::json;

#[test]
fn healthcheck_fails_while_the_audit_log_is_not_writable() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    let path = std::env::temp_dir().join(format!("health-{}", aac_broker::util::random_hex(8)));
    let listener = UnixListener::bind(&path).expect("listener");
    let service = std::thread::spawn(move || {
        for writable in ["no", "yes"] {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut request = [0; 512];
            let _ = socket.read(&mut request).expect("request");
            socket
                .write_all(b"HTTP/1.0 200 OK\r\n\r\nrelay connected: no\n")
                .expect("status");
            writeln!(socket, "audit writable: {writable}").expect("body");
        }
    });
    for code in [1, 0] {
        let out = Command::new(env!("CARGO_BIN_EXE_aac-broker"))
            .env_clear()
            .env("AAC_BROKER_SOCKET", &path)
            .arg("healthcheck")
            .output()
            .expect("probe");
        assert_eq!(out.status.code(), Some(code));
    }
    service.join().expect("service");
    fs::remove_file(&path).expect("cleanup");
}

#[test]
fn verify_directory_and_collector_export() {
    let dir = std::env::temp_dir().join(format!("verify-{}", aac_broker::util::random_hex(8)));
    fs::create_dir(&dir).expect("directory");
    let log = AuditFile::open(&dir).expect("open");
    log.write("request", json!({"reason":"private-marker"}))
        .expect("write");
    let raw = fs::read(dir.join(AUDIT_FILE)).expect("read");
    for bin in [
        env!("CARGO_BIN_EXE_aac-broker"),
        env!("CARGO_BIN_EXE_boopie"),
    ] {
        let verify = || {
            let mut cmd = Command::new(bin);
            cmd.env_clear().arg("audit-verify");
            cmd
        };
        let out = verify()
            .env("STATE_DIRECTORY", &dir)
            .output()
            .expect("verify");
        assert!(out.status.success());
        let summary = String::from_utf8(out.stdout).expect("summary");
        assert!(summary.contains("seq 1..2 head ") && !summary.contains("private-marker"));
        assert_eq!(
            verify().arg(&dir).output().expect("path").stdout,
            summary.as_bytes()
        );
        assert_eq!(verify().output().expect("missing").status.code(), Some(2));
        assert_eq!(
            verify()
                .arg(dir.join("absent"))
                .output()
                .expect("io")
                .status
                .code(),
            Some(2)
        );
        for extra in 0..=2 {
            let mut child = verify()
                .arg("-")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("stdin");
            let mut input = child.stdin.take().expect("pipe");
            input.write_all(&raw).expect("export");
            if extra > 0 {
                input.write_all(b"private-marker\n").expect("unvouched");
            }
            if extra == 2 {
                input.write_all(&raw).expect("corrupt");
            }
            drop(input);
            let result = child.wait_with_output().expect("finish");
            assert_eq!(result.status.code(), Some(i32::from(extra == 2)));
            assert!(!String::from_utf8_lossy(&result.stderr).contains("private-marker"));
            if extra == 0 {
                assert!(summary.ends_with(&String::from_utf8(result.stdout).expect("head")));
            } else if extra == 1 {
                assert!(String::from_utf8_lossy(&result.stderr).contains("unvouched tail"));
                assert!(String::from_utf8_lossy(&result.stdout).contains("unvouched_tail 1"));
            }
        }
    }
    assert_eq!(fs::read(dir.join(AUDIT_FILE)).expect("read"), raw);
    fs::OpenOptions::new()
        .append(true)
        .open(dir.join(AUDIT_FILE))
        .expect("other writer")
        .write_all(b"private-marker")
        .expect("foreign append");
    log.write("stop", json!({})).expect("resume");
    let verified = Command::new(env!("CARGO_BIN_EXE_boopie"))
        .arg("audit-verify")
        .arg(&dir)
        .output()
        .expect("verify");
    assert!(verified.status.success());
    let warning = String::from_utf8_lossy(&verified.stderr);
    assert!(warning.contains("foreign") && !warning.contains("private-marker"));
    drop(log);
    fs::remove_dir_all(dir).expect("cleanup");
}
