//! Run the actual offline commands against state written by the services.
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use aac_broker::broker::{Broker, Decision};
use aac_broker::config::Settings;
use aac_broker::console::{self, Console, OpenOpts, TrustConfig};
use aac_broker::persist::{DenyList, Pairings, ReplayCheck, ReplaySet};
use aac_broker::push::Recorder;
use aac_broker::{secrets, util, web};
use ap_client::{CredentialQuery, IdentityFingerprint};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const BROKER: &str = env!("CARGO_BIN_EXE_aac-broker");
const CONSOLE: &str = env!("CARGO_BIN_EXE_boopie");
const ORIGIN: &str = "https://example.com";
const APPROVER: &str = "approver";
const MARKER: &str = "credential-value-must-not-escape";
const TRUST: &str = r#"{"vaults":[{"name":"agents","services":[{"name":"api","host":"example.com","scheme":"https","credential":{"header":"authorization","value_file":"api.token"},"permission":"approval"}]}]}"#;

fn dir() -> PathBuf {
    let path = std::env::temp_dir().join(format!("state-test-{}", util::random_hex(12)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .expect("private directory");
    path
}

fn write(path: &Path, text: &str) {
    use std::io::Write;
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .expect("open")
        .write_all(text.as_bytes())
        .expect("write");
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).expect("read")
}

fn run(bin: &str, state: &Path, args: &[&str], ok: bool, markers: &[&str]) -> Output {
    let mut command = Command::new(bin);
    command.env_clear();
    if state.join("creds").exists() {
        command.env("CREDENTIALS_DIRECTORY", state.join("creds"));
    }
    let output = command
        .env("STATE_DIRECTORY", state)
        .env("BOOPIE_CONFIG", state.join("trust.json"))
        .arg("state")
        .args(args)
        .output()
        .expect("command");
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(MARKER));
        for marker in markers {
            assert!(!text.contains(marker));
        }
    }
    assert_eq!(
        output.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn get(path: &str) -> http::Request<Empty<Bytes>> {
    http::Request::get(path)
        .header("x-approver-email", APPROVER)
        .body(Empty::new())
        .expect("request")
}

#[tokio::test(start_paused = true)]
async fn broker_round_trip_preserves_protections_but_excludes_windows() {
    let src = dir();
    let dst = dir();
    let creds = src.join("creds");
    fs::create_dir(&creds).expect("credentials");
    for name in ["psks.json", "ntfy_token", "bws_token", "identity"] {
        write(&creds.join(name), MARKER);
    }
    let pending = src.join("secret-grants");
    fs::create_dir(&pending).expect("grants");
    write(&pending.join("pending.json"), MARKER);
    write(&src.join("audit.log.1"), MARKER);
    let now = util::unix_now();
    let nonce = json!({"n":util::random_hex(16), "id":util::random_hex(32), "t":now});
    write(
        &src.join("secret-nonces.json"),
        &json!({"entries":[nonce]}).to_string(),
    );
    let push = Arc::new(Recorder::default());
    let open = |path: &Path| {
        let item = json!({"item":{"label":"example","fields":{"password":MARKER}}});
        Broker::new(
            Settings::new(ORIGIN),
            secrets::parse_items(item.to_string().as_bytes()).expect("item"),
            vec!["agent".into()],
            &IdentityFingerprint([9; 32]),
            path,
            push.clone(),
        )
        .expect("broker")
    };
    let fp = IdentityFingerprint([1; 32]);
    let ask = |broker: &Arc<Broker>, id: &str| {
        let query = CredentialQuery::Id("item::test".into());
        broker.on_handshake(&fp, Some("agent"));
        broker.on_requested(&fp, &query, id);
        let (tx, rx) = tokio::sync::oneshot::channel();
        broker.on_request(query, fp, tx);
        rx
    };
    let broker = open(&src);
    let rx = ask(&broker, "request");
    let files = || {
        fs::read_dir(&src)
            .expect("state")
            .map(|e| e.expect("entry").file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = files();
    let id = &broker.overview().requests[0].id;
    assert_eq!(broker.approve(id, APPROVER, Some(5)), Decision::Done);
    assert_eq!(files(), before);
    assert!(rx.await.expect("reply").approved);
    assert_eq!(broker.overview().windows.len(), 1);
    broker
        .deny_list_add(&IdentityFingerprint([2; 32]), APPROVER)
        .expect("deny");
    let backup = dir().join("broker.json");
    let file = backup.to_str().expect("path");
    let export = run(BROKER, &src, &["export", "--to", file], true, &[]);
    assert!(export.stdout.is_empty());
    assert_eq!(
        fs::metadata(&backup).expect("file").permissions().mode() & 0o777,
        0o600
    );
    let text = read(&backup);
    assert!(!text.contains(MARKER));
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    assert_eq!(export.stderr, format!("sha256 {digest}\n").as_bytes());
    run(BROKER, &src, &["export", "--to", file], false, &[]);
    assert_eq!(read(&backup), text);
    run(BROKER, &src, &["import", file], false, &[]);
    let before = files();
    assert!(broker.revoke_window(&fp, "item", APPROVER));
    assert_eq!(files(), before);
    let rx = ask(&broker, "another");
    let req = broker
        .overview()
        .requests
        .into_iter()
        .find(|r| r.status == aac_broker::broker::Status::Waiting)
        .expect("waiting");
    assert_eq!(broker.approve(&req.id, APPROVER, Some(1)), Decision::Done);
    assert!(rx.await.expect("reply").approved);
    assert_eq!(broker.overview().windows.len(), 1);
    assert_eq!(files(), before);
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    broker.housekeeping();
    assert!(broker.overview().windows.is_empty());
    assert_eq!(files(), before);

    let snapshot: Value = serde_json::from_str(&text).expect("backup");
    for key in ["windows", "window_records"] {
        assert!(snapshot.get(key).is_none());
        assert!(snapshot["state"].get(key).is_none());
        let mut bad = snapshot.clone();
        bad["state"][key] = json!([]);
        write(&backup, &bad.to_string());
        run(BROKER, &dst, &["import", file], false, &[]);
        assert_eq!(fs::read_dir(&dst).expect("empty").count(), 0);
    }
    write(&backup, &text);

    run(BROKER, &dst, &["import", file, "--dry-run"], true, &[]);
    assert_eq!(fs::read_dir(&dst).expect("empty").count(), 0);
    run(
        BROKER,
        &dst,
        &["import", file, "--sha256", &digest],
        true,
        &[],
    );
    assert!(!dst.join("window-records.json").exists());
    assert_eq!(
        serde_json::from_str::<Value>(&read(&dst.join("secret-nonces.json"))).expect("nonce")["entries"]
            [0],
        nonce
    );
    assert!(!dst.join("secret-grants").exists());
    let restored = open(&dst);
    let view = restored.overview();
    assert_eq!(view.deny_list.len(), 1);
    assert_eq!(view.pairings[0].name, "agent");
    assert!(view.windows.is_empty());
    assert!(!ask(&restored, "request").await.expect("replay").approved);
    let mut rx = ask(&restored, "fresh");
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    let page = web::router(restored).oneshot(get("/")).await.expect("page");
    assert!(page.status().is_success());
    let body = page.into_body().collect().await.expect("body").to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains(MARKER));
    assert!(!format!("{:?}", push.take()).contains(MARKER));
    let log = read(&dst.join("audit.log"));
    assert!(log.contains("state_import"));
    assert!(!log.contains(MARKER));
    assert!(!log.contains(&digest));
}

#[test]
fn broker_merge_keeps_local_denials_psk_bindings_and_replay_entries() {
    let src = dir();
    let dst = dir();
    let fp = util::random_hex(32);
    let now = util::unix_now();
    for (root, name) in [(&src, "original"), (&dst, "current")] {
        DenyList::load(root)
            .expect("list")
            .add(&util::random_hex(32), Some(name), APPROVER, now)
            .expect("deny");
        Pairings::load(root)
            .expect("pairings")
            .observe(&fp, name, now)
            .expect("observe");
        assert_eq!(
            ReplaySet::load(root, 86400)
                .expect("set")
                .check_and_insert(name, now),
            ReplayCheck::Fresh
        );
    }
    let backup = src.join("copy");
    let file = backup.to_str().expect("path");
    run(BROKER, &src, &["export", "--to", file], true, &[]);
    run(BROKER, &dst, &["import", file], true, &[]);
    let deny = DenyList::load(&dst).expect("deny");
    assert_eq!(deny.entries().len(), 2);
    assert_eq!(
        Pairings::load(&dst).expect("pairings").name_of(&fp),
        Some("current")
    );
    let mut set = ReplaySet::load(&dst, 86400).expect("replay");
    for name in ["original", "current"] {
        assert!(deny.contains_psk(name));
        assert_eq!(set.check_and_insert(name, now), ReplayCheck::Replayed);
    }
    let before = read(&dst.join("deny-list.json"));
    let log = read(&dst.join("audit.log"));
    let original: Value = serde_json::from_str(&read(&backup)).expect("backup");
    for (pointer, value) in [
        ("/version", json!(2)),
        ("/kind", json!("console-state")),
        ("/state/deny_list/fingerprints/0/fp", json!(MARKER)),
        ("/state/pairings/pairings/0/name", json!("bad name")),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(pointer).expect("field") = value;
        write(&backup, &bad.to_string());
        run(BROKER, &dst, &["import", file], false, &[]);
    }
    assert_eq!(before, read(&dst.join("deny-list.json")));
    assert_eq!(log, read(&dst.join("audit.log")));
}

#[test]
fn console_lock_lasts_until_the_console_is_dropped() {
    let state = dir();
    let creds = dir();
    write(&creds.join("api.token"), MARKER);
    let open = || {
        Console::open(
            TrustConfig::parse(TRUST.as_bytes()).expect("config"),
            &state,
            &creds,
            OpenOpts::new(ORIGIN, "proxy"),
        )
    };
    let first = open().expect("first console");
    let error = open().err().expect("second console must be refused");
    assert!(error.contains("console.lock"));
    assert!(!error.contains(MARKER));
    drop(first);
    open().expect("console restarts after lock release");
}

#[tokio::test]
async fn imported_sessions_are_history_only_and_local_sessions_are_unchanged() {
    let src = dir();
    let creds = dir();
    write(&creds.join("api.token"), MARKER);
    let push = Arc::new(Recorder::default());
    let open = |path: &Path| {
        let mut opts = OpenOpts::new(ORIGIN, "proxy");
        opts.notifier = Some(push.clone());
        Console::open(
            TrustConfig::parse(TRUST.as_bytes()).expect("config"),
            path,
            &creds,
            opts,
        )
    };
    let console = open(&src).expect("console");
    let id = console
        .create_session("test", APPROVER, "agents", &["api".into()], 2)
        .expect("session");
    let token = console.take_reveal(&id, APPROVER).expect("token");
    let markers = &[token.as_str()];
    let export = run(CONSOLE, &src, &["export"], true, markers);
    let backup = dir().join("sessions");
    let file = backup.to_str().expect("path");
    let text = String::from_utf8(export.stdout).expect("utf-8");
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    assert!(text.contains(&hash));
    write(&backup, &text);
    write(&src.join("trust.json"), TRUST);
    run(CONSOLE, &src, &["import", file], false, markers);
    console.stop_session(&id, APPROVER).expect("stop");
    drop(console);
    let fresh = dir();
    let rejected = run(
        CONSOLE,
        &fresh,
        &["import", file, "--open-sessions"],
        false,
        markers,
    );
    assert_eq!(rejected.status.code(), Some(2));
    assert_eq!(fs::read_dir(&fresh).expect("empty").count(), 0);

    let live = dir();
    let local = open(&live)
        .expect("local console")
        .create_session("local", APPROVER, "agents", &["api".into()], 2)
        .expect("local session");
    for (state, imported, active) in [(&fresh, 1, 0), (&live, 1, 1), (&src, 0, 0)] {
        write(&state.join("trust.json"), TRUST);
        let preview = run(
            CONSOLE,
            state,
            &["import", file, "--dry-run"],
            true,
            markers,
        );
        let summary: Value = serde_json::from_slice(&preview.stdout).expect("preview");
        assert_eq!(summary["imported_ended"], imported);
        assert_eq!(summary["open_before"], active);
        assert_eq!(summary["open_after"], active);
        assert!(!String::from_utf8_lossy(&preview.stdout).contains(&id));
        run(CONSOLE, state, &["import", file], true, markers);
        let console = open(state).expect("restored");
        let session = console.session(&id).expect("session");
        assert!(!session.open && session.stopped);
        if state == &live {
            assert!(console.session(&local).expect("existing").open);
        }
        assert!(console.take_reveal(&id, APPROVER).is_none());
        let response = console::router(console)
            .oneshot(get(&format!("/sessions/{id}")))
            .await
            .expect("page");
        assert!(response.status().is_success());
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let log = read(&state.join("audit.log"));
        assert!(log.contains("state_import"));
        for surface in [
            String::from_utf8_lossy(&body).into_owned(),
            log,
            format!("{:?}", push.take()),
        ] {
            for needle in [MARKER, &token, &hash] {
                assert!(!surface.contains(needle));
            }
        }
    }

    let original: Value = serde_json::from_str(&text).expect("backup");
    let before = read(&live.join("sessions.json"));
    let log = read(&live.join("audit.log"));
    run(
        CONSOLE,
        &live,
        &["import", file, "--sha256", MARKER],
        false,
        markers,
    );
    for (key, value) in [
        ("token", json!(token)),
        ("vault", json!(token)),
        ("services", json!([MARKER])),
        ("token_hash", json!(MARKER)),
        ("id", json!(util::random_hex(16))), // different id, same token hash
    ] {
        let mut bad = original.clone();
        bad["state"]["sessions"][0][key] = value;
        write(&backup, &bad.to_string());
        run(CONSOLE, &live, &["import", file], false, markers);
    }
    let mut expired = original.clone();
    expired["state"]["sessions"][0]["ends_unix"] = json!(1);
    write(&backup, &expired.to_string());
    let other = dir();
    write(&other.join("trust.json"), TRUST);
    run(CONSOLE, &other, &["import", file], true, markers);
    assert!(
        open(&other)
            .expect("expired")
            .session(&id)
            .expect("row")
            .stopped
    );

    let mut crowded = original.clone();
    crowded["state"]["sessions"] = Value::Array(
        (0..200)
            .map(|i| {
                let mut row = original["state"]["sessions"][0].clone();
                row["id"] = json!(format!("{i:032x}"));
                row["token_hash"] = json!(format!("{i:064x}"));
                row
            })
            .collect(),
    );
    write(&backup, &crowded.to_string());
    run(CONSOLE, &live, &["import", file], false, markers);
    assert_eq!(before, read(&live.join("sessions.json")));
    assert_eq!(log, read(&live.join("audit.log")));
}

#[test]
fn backup_paths_are_bounded_private_and_never_follow_links() {
    let state = dir();
    let backup = state.join("backup");
    let file = backup.to_str().expect("path");
    let link = state.join("link");
    let name = link.to_str().expect("path");
    symlink(&backup, &link).expect("symlink");
    run(BROKER, &state, &["export", "--to", name], false, &[]);
    run(BROKER, &state, &["export", "--to", file], true, &[]);
    run(BROKER, &state, &["import", name], false, &[]);
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o644)).expect("mode");
    run(BROKER, &state, &["import", file], false, &[]);
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::OpenOptions::new()
        .write(true)
        .open(&backup)
        .expect("open")
        .set_len(8 * 1024 * 1024 + 1)
        .expect("size");
    run(BROKER, &state, &["import", file], false, &[]);
    assert!(!state.join("audit.log").exists());
    let target = state.join("private");
    write(&target, MARKER);
    symlink(&target, state.join("audit.log")).expect("audit link");
    let valid = run(BROKER, &state, &["export"], true, &[]);
    write(&backup, &String::from_utf8(valid.stdout).expect("json"));
    run(BROKER, &state, &["import", file], false, &[]);
    assert_eq!(read(&target), MARKER);
    assert!(!state.join("deny-list.json").exists());
    symlink(&backup, state.join("deny-list.json")).expect("symlink");
    run(BROKER, &state, &["export"], false, &[]);
}
