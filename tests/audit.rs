//! Both binaries verify the same raw stream without starting a service,
//! taking its lock or requiring any credentials.
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use aac_broker::audit::{AUDIT_FILE, AuditFile};
use serde_json::json;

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
        for broken in [false, true] {
            let mut child = verify()
                .arg("-")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("stdin");
            let mut input = child.stdin.take().expect("pipe");
            input.write_all(&raw).expect("export");
            input.write_all(b"private-marker\n").expect("unvouched");
            if broken {
                input.write_all(&raw).expect("corrupt");
            }
            drop(input);
            let result = child.wait_with_output().expect("finish");
            assert_eq!(result.status.code(), Some(i32::from(broken)));
            assert!(!String::from_utf8_lossy(&result.stderr).contains("private-marker"));
            if !broken {
                assert!(String::from_utf8_lossy(&result.stderr).contains("unvouched tail"));
                assert!(String::from_utf8_lossy(&result.stdout).contains("unvouched_tail 1"));
            }
        }
    }
    assert_eq!(fs::read(dir.join(AUDIT_FILE)).expect("read"), raw);
    drop(log);
    fs::remove_dir_all(dir).expect("cleanup");
}
