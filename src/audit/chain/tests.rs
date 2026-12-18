use super::*;
use crate::audit::{AUDIT_FILE, AuditFile};
use crate::testutil::{temp_dir, write_private};
use serde_json::json;
use std::fs;

#[test]
fn rotation_restart_and_exclusion() {
    let dir = temp_dir("chain");
    for n in [40, 3] {
        let log = AuditFile::open_with_limit(&dir, 200).expect("open");
        assert!(AuditFile::open(&dir).is_err());
        for _ in 0..n {
            log.write("request", json!({"seq":0,"prev":"","event":"fake"}))
                .expect("write");
        }
    }
    let summary = verify(&dir).expect("chain");
    assert!(summary.contains("seq 34..44"), "{summary}");
    fs::rename(dir.join(AUDIT_FILE), dir.join("audit.log.1")).expect("simulate rotation");
    let log = AuditFile::open(&dir).expect("recover from .1");
    log.write("request", json!({})).expect("write");
    assert!(
        fs::read_to_string(dir.join(AUDIT_FILE))
            .expect("read")
            .contains("\"seq\":45")
    );
}

#[test]
fn changes_fail_at_the_next_broken_link_without_echoing_content() {
    let dir = temp_dir("edit");
    let log = AuditFile::open(&dir).expect("open");
    for i in 0..4 {
        log.write("request", json!({"n":i})).expect("write");
    }
    let text = fs::read_to_string(dir.join(AUDIT_FILE)).expect("read");
    let lines: Vec<_> = text.lines().collect();
    let fails = |text: String, at: &str| {
        let mut check = Check::default();
        let Err(Failure::Broken(msg)) = check.read("log", text.as_bytes()) else {
            panic!("expected break");
        };
        assert!(msg.starts_with(at), "{msg}");
        assert!(!msg.contains("marker"));
    };
    fails(
        text.replacen("request", "requesT", 1),
        "log:3: seq 3: prev mismatch",
    );
    fails(
        text.replace(&format!("{}\n", lines[1]), ""),
        "log:2: seq 3: seq gap",
    );
    let mut swapped = lines.clone();
    swapped.swap(1, 2);
    fails(swapped.join("\n"), "log:2:");
    fails(
        text.replace(lines[1], &format!("{0}\n{0}", lines[1])),
        "log:3:",
    );
    fails(text.replace("\"seq\":2", "\"seq\":7"), "log:2:");
    fails(text.replace(lines[1], "marker"), "log:2:");
    fails(text.replace(lines[1], "{\"marker\":"), "log:2:");
    for extra in ["{\"", "marker", r#"{"event":"request","unix":0}"#] {
        fails(
            text.replace(lines[1], &format!("{extra}\n{}", lines[1])),
            "log:2:",
        );
    }
    let mut forged: Value = serde_json::from_str(lines[1]).expect("record");
    forged["event"] = json!("chain_resume");
    forged["why"] = json!("torn_tail");
    forged["failed"] = json!(0);
    forged["torn"] = json!([digest(b"{\"")]);
    fails(
        text.replace(lines[1], &format!("{{\"\n{forged}")),
        "log:4: seq 3: prev mismatch",
    );
}

#[test]
fn malformed_legacy_lines_are_skipped_only_before_an_upgrade() {
    let dir = temp_dir("legacy");
    let path = dir.join(AUDIT_FILE);
    let last = r#"{"event":"stop","unix":1}"#;
    write_private(
        &path,
        format!("{{\"event\":\"start\",\"unix\":0}}\ninvalid\n{last}\n{{\"cut").as_bytes(),
    );
    let log = AuditFile::open(&dir).expect("upgrade");
    log.write("start", json!({})).expect("write");
    let text = fs::read_to_string(&path).expect("read");
    assert!(text.contains(&digest(last.as_bytes())));
    assert!(
        verify(&dir)
            .expect("upgrade accepted")
            .contains("legacy 4 torn 0")
    );
    let suffix = text.lines().last().expect("mid-chain record");
    for prefix in ["invalid", last] {
        let mut check = Check::default();
        assert!(
            check
                .read("log", format!("{prefix}\n{suffix}\n").as_bytes())
                .is_err()
        );
    }
    fs::write(&path, text.replace(last, &last.replace("stop", "edit"))).expect("tamper");
    assert!(verify(&dir).is_err());
}

#[test]
fn upgrade_torn_tail_and_unlinked() {
    let dir = temp_dir("upgrade");
    let path = dir.join(AUDIT_FILE);
    let legacy = br#"{"unix":0,"event":"start"}"#;
    write_private(&path, legacy);
    let log = AuditFile::open(&dir).expect("upgrade");
    log.write("request", json!({})).expect("write");
    drop(log);
    let text = fs::read_to_string(&path).expect("read");
    assert!(text.contains(&digest(legacy)));
    write_private(&path, &text.as_bytes()[..text.len() - 7]);
    assert!(verify(&dir).expect("warning").contains("unvouched_tail 1"));
    let log = AuditFile::open(&dir).expect("resume");
    log.write("stop", json!({})).expect("write");
    assert!(verify(&dir).expect("intact").contains("legacy 1 torn 1"));
    drop(log);
    write_private(&path, b"garbage");
    let _log = AuditFile::open(&dir).expect("unlinked");
    assert!(
        fs::read_to_string(&path)
            .expect("read")
            .contains("unlinked")
    );
    assert!(verify(&dir).is_err());
}

#[test]
fn recovery_commits_to_every_fragment_even_across_rotation() {
    let dir = temp_dir("torn-rotation");
    let path = dir.join(AUDIT_FILE);
    drop(AuditFile::open(&dir).expect("open"));
    fs::rename(&path, dir.join("audit.log.1")).expect("rotate");
    fs::write(&path, b"{\"first\nsecond").expect("crash");
    drop(AuditFile::open(&dir).expect("reopen"));
    let text = fs::read_to_string(&path).expect("read");
    assert!(text.contains("torn_tail") && text.contains(&digest(b"second")));
    assert!(verify(&dir).expect("recovered").contains("torn 2"));
    fs::write(&path, text.replace("second", "different")).expect("tamper");
    assert!(verify(&dir).is_err());
    fs::write(&path, b"fragment\n".repeat(9)).expect("over limit");
    drop(AuditFile::open(&dir).expect("open unlinked"));
    assert!(
        fs::read_to_string(&path)
            .expect("read")
            .contains("unlinked")
    );
    assert!(verify(&dir).is_err());
}

#[test]
fn retry_after_failed_write_preserves_partial_bytes_and_counts_failures() {
    for n in [0, 7] {
        let dir = temp_dir("retry-write");
        let log = AuditFile::open(&dir).expect("open");
        log.fail_next_append(n);
        assert!(log.write("request", json!({})).is_err());
        assert!(log.health().contains("no"));
        log.write("request", json!({})).expect("recovered");
        assert!(log.health().contains("yes"));
        let summary = verify(&dir).expect("chain");
        assert!(
            summary.contains(&format!("torn {} failed 1", usize::from(n != 0))),
            "{summary}"
        );
        let raw = fs::read_to_string(dir.join(AUDIT_FILE)).expect("read");
        assert!(raw.contains("write_error"));
    }
    let dir = temp_dir("repeated-failure");
    let log = AuditFile::open(&dir).expect("open");
    for _ in 0..2 {
        log.fail_next_append(4);
        assert!(log.write("request", json!({})).is_err());
    }
    log.write("request", json!({})).expect("recovered");
    assert!(verify(&dir).expect("chain").contains("torn 2 failed 2"));
}

#[test]
fn a_failed_sync_denies_authorization_without_reusing_the_appended_sequence() {
    let dir = temp_dir("sync-failure");
    let log = AuditFile::open_with_limit(&dir, 200).expect("open");
    log.fail_next_sync();
    assert!(log.write_durable("authorize", json!({})).is_err());
    assert!(log.health().contains("no"));
    log.write_durable("retry", json!({})).expect("recovered");
    assert!(log.health().contains("yes"));
    assert!(
        verify(&dir)
            .expect("chain across rotation")
            .contains("failed 1")
    );
}

#[test]
fn foreign_bytes_are_vouched_but_shrinkage_breaks_the_chain() {
    let dir = temp_dir("foreign");
    let path = dir.join(AUDIT_FILE);
    let log = AuditFile::open(&dir).expect("open");
    let mut other = fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open");
    other.write_all(b"fragment\nsecond").expect("append");
    log.write("request", json!({})).expect("write");
    assert!(verify(&dir).expect("verified").contains("torn 2"));
    let raw = fs::read_to_string(&path).expect("read");
    assert!(raw.contains("foreign") && raw.contains(&digest(b"second")));
    other.set_len(0).expect("truncate");
    log.write("request", json!({})).expect("write");
    assert!(fs::read_to_string(&path).expect("read").contains("shrunk"));
    assert!(verify(&dir).is_err());
}

#[test]
fn failed_rotation_does_not_move_the_active_generation() {
    let dir = temp_dir("rotate-error");
    let log = AuditFile::open_with_limit(&dir, 200).expect("open");
    let obstacle = dir.join("audit.log.10");
    fs::create_dir(&obstacle).expect("obstacle");
    fs::write(dir.join("audit.log.9"), b"").expect("file");
    assert!(log.write("request", json!({})).is_err());
    assert_eq!(log.inner.lock().expect("lock").generation, 0);
    fs::remove_dir(obstacle).expect("remove");
    log.write("request", json!({})).expect("retry");
    assert!(verify(&dir).expect("chain").contains("failed 1"));
}

#[test]
fn lock_and_log_never_follow_links() {
    let dir = temp_dir("links");
    let other = dir.join("private");
    write_private(&other, b"marker");
    for name in ["audit.lock", AUDIT_FILE, "audit.log.1"] {
        let path = dir.join(name);
        std::os::unix::fs::symlink(&other, &path).expect("symlink");
        assert!(AuditFile::open(&dir).is_err());
        assert_eq!(fs::read(&other).expect("unchanged"), b"marker");
        fs::remove_file(path).expect("remove link");
    }
}

#[test]
fn no_long_hex_runs() {
    let dir = temp_dir("hashes");
    let log = AuditFile::open(&dir).expect("open");
    for _ in 0..1000 {
        log.write("request", json!({})).expect("write");
    }
    let text = fs::read(dir.join(AUDIT_FILE)).expect("read");
    assert!(
        !text
            .windows(64)
            .any(|w| w.iter().all(u8::is_ascii_hexdigit))
    );
}
