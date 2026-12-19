use super::*;
use crate::admin_api::ApprovalCode;
use crate::agent_cli::Format;
use crate::push::Recorder;
use crate::sealed::{SealKey, seal};

// RFC 6238 Appendix B: SHA-256 at Unix second 59.
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const CODE: &str = "46119246";
const BAD: &str = "87654321";
const FILE: &str = "break-glass.json";
const INITIAL: &[u8] = br#"{"used_step":0,"attempts":[]}"#;

fn restart(mut f: Fix, now: fn() -> u64) -> Fix {
    drop(f.console);
    let mut opts = OpenOpts::new(ORIGIN, "proxy");
    opts.break_glass = true;
    opts.config_path = Some(f.config_path.clone());
    let config = TrustConfig::load(&f.config_path).expect("config");
    f.console = Console::open(config, &f.state, &f.creds, opts).expect("restart");
    Arc::get_mut(&mut f.console)
        .expect("owner")
        .break_glass
        .as_mut()
        .expect("enabled")
        .clock = now;
    f
}

pub(super) fn enabled(config: &str) -> Fix {
    let f = fixture(config);
    write_private(&f.creds.join("break_glass_seed"), SEED.as_bytes());
    write_private(&f.state.join(FILE), INITIAL);
    restart(f, || 59)
}

fn request(id: &str, code: &str) -> Request {
    Request::ApprovalBreakGlass {
        id: id.to_string(),
        code: ApprovalCode(Zeroizing::new(code.to_string())),
    }
}

async fn attempt(f: &Fix, hold: &HoldNow, code: &str) -> admin_api::Reply {
    admin_socket::dispatch(&f.console, request(&hold.approval_id, code), "uid:0").await
}

#[test]
fn requires_private_canonical_seed_and_existing_state_and_accepts_sealed_seed() {
    let f = fixture(FULL);
    drop(f.console);
    let seed = f.creds.join("break_glass_seed");
    let state = f.state.join(FILE);
    let open = || {
        let mut opts = OpenOpts::new(ORIGIN, "proxy");
        opts.break_glass = true;
        Console::open(
            TrustConfig::parse(FULL.as_bytes()).expect("config"),
            &f.state,
            &f.creds,
            opts,
        )
    };
    write_private(&state, INITIAL);
    assert!(open().is_err());
    for bad in [
        "",
        "private-not-base32",
        &SEED[..51],
        &SEED.to_lowercase(),
        &format!("{SEED}="),
    ] {
        write_private(&seed, bad.as_bytes());
        let err = open().err().expect("bad seed");
        assert!(!err.contains(SEED) && !err.contains("private-not-base32"));
    }
    write_private(&seed, SEED.as_bytes());
    std::os::unix::fs::symlink(&seed, f.creds.join("alias")).expect("alias");
    assert!(read_credential(&f.creds, "alias").is_err());
    std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(open().is_err());
    let key = SealKey::generate();
    write_private(&f.creds.join("seal_key"), key.encode().as_bytes());
    let sealed = seal(&key.public(), "break_glass_seed", SEED.as_bytes()).expect("seal");
    write_private(&f.creds.join("break_glass_seed.sealed"), sealed.as_bytes());
    assert!(open().is_err());
    std::fs::remove_file(seed).expect("sealed only");
    assert!(open().is_ok());
    std::fs::remove_file(&state).expect("missing state");
    assert!(open().is_err());
    write_private(&state, b"{}");
    assert!(open().is_err());
}

#[tokio::test]
async fn disabled_by_default_and_a_code_never_supplies_a_gate_identity() {
    let f = fixture(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    assert!(!attempt(&f, &hold, CODE).await.ok);
    assert_eq!(events(&audit(&f), "break_glass")[0]["outcome"], "disabled");
    f.console
        .approve(&hold.approval_id, EMAIL, ApproveMode::Once)
        .expect("ordinary approval");

    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["approvers"] = json!([EMAIL, "second-approver"]);
    config["vaults"][0]["services"][0]["two_person"] = json!(true);
    let f = enabled(&config.to_string());
    let mut two = held(start(&f, "GET", "/v1/a"));
    let restricted = held(start_on(&f, OTHER, "GET", "/"));
    f.console
        .approve(&two.approval_id, EMAIL, ApproveMode::Once)
        .expect("first vote");
    assert!(f.console.approvals().is_empty());
    for hold in [&two, &restricted] {
        assert_eq!(
            attempt(&f, hold, CODE).await.error,
            Some(ErrorKind::NotFound)
        );
    }
    assert!(two.rx.try_recv().is_err());
    let log = audit(&f);
    assert!(
        events(&log, "break_glass")
            .iter()
            .all(|e| e["id"].is_null())
    );
    assert_eq!(events(&log, "approval_vote").len(), 1);
    assert!(events(&log, "approve").is_empty());
}

#[tokio::test]
async fn break_glass_blocks_socket_standing_allow_but_not_restrictions() {
    let f = enabled(FULL);
    for permission in [Permission::Always, Permission::Never] {
        let req = Request::GrantSet {
            id: f.id.clone(),
            target: "up/read".into(),
            permission,
        };
        let reply = admin_socket::dispatch(&f.console, req, "uid:0").await;
        assert_eq!(reply.ok, permission == Permission::Never);
    }
}

#[tokio::test]
async fn a_terminal_code_cannot_replace_a_passkey_or_release_a_queued_request() {
    let mut config: Value = serde_json::from_str(FULL).expect("config");
    config["vaults"][0]["services"][0]["step_up"] = json!(true);
    let mut f = enabled(&config.to_string());
    let mut marked = held(start(&f, "GET", "/v1/a"));
    assert_eq!(
        attempt(&f, &marked, CODE).await.error,
        Some(ErrorKind::NotFound)
    );
    assert!(marked.rx.try_recv().is_err());
    Arc::get_mut(&mut f.console).expect("owner").schedule = crate::schedule::Schedule::test(
        r#"{"quiet":{"start":"23:00","end":"00:01","action":"queue"}}"#,
        59,
        Arc::new(Recorder::default()),
    );
    let mut queued = held(start_on(&f, OTHER, "GET", "/"));
    assert!(f.console.approvals().is_empty());
    assert_eq!(
        attempt(&f, &queued, CODE).await.error,
        Some(ErrorKind::NotFound)
    );
    assert!(queued.rx.try_recv().is_err());
    assert!(events(&audit(&f), "approval_vote").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_push_requires_explicit_terminal_approval_once_without_disclosure() {
    let mut f = enabled(FULL);
    // Capture the queued prompt but never deliver it.
    let offline = Arc::new(Recorder::default());
    Arc::get_mut(&mut f.console).expect("owner").notifier = Some(offline.clone());
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = hold.approval_id.clone();
    let path = temp_dir("terminal").join("admin.sock");
    let listener = admin_socket::bind(path.to_str().expect("path")).expect("bind");
    let listener = tokio::net::UnixListener::from_std(listener).expect("listener");
    let server = tokio::spawn(serve_admin_socket(f.console.clone(), listener));
    for (minutes, remember) in [(None, false), (Some(1), false), (None, true)] {
        let req = Request::ApprovalApprove {
            id: id.clone(),
            minutes,
            remember,
        };
        assert!(!ask(&path, req).await.ok);
    }
    let bad = ask(&path, request(&id, BAD)).await;
    assert!(!bad.ok && hold.rx.try_recv().is_err());
    let page = text(send(&f.console, get(&format!("/approvals/{id}"))).await).await;
    assert!(page.contains("Approve once"));
    let mut public = format!("{bad:?}{page}{:?}", request(&id, CODE));
    let selected = id.clone();
    let (ran, prompt) = tokio::task::spawn_blocking(move || {
        let mut prompt = String::new();
        let ran = crate::admin_cli::break_glass(&path, &selected, Format::Json, |summary| {
            prompt = summary;
            Ok(CODE.into())
        });
        (ran, prompt)
    })
    .await
    .expect("CLI");
    assert!(prompt.contains(&id) && prompt.contains("/v1/a") && prompt.contains("body_sha256"));
    assert_eq!(ran.code, 0);
    let info: admin_api::ApprovalInfo = serde_json::from_str(&ran.stdout).expect("decision");
    assert_eq!(info.mode.as_deref(), Some("once"));
    assert_eq!(
        info.by,
        format!("uid:{}", rustix::process::geteuid().as_raw())
    );
    assert!(hold.rx.try_recv().expect("decision").is_some());
    let mut next = held(start(&f, "GET", "/v1/a"));
    assert!(!attempt(&f, &next, CODE).await.ok);
    let deny = Request::ApprovalDeny {
        id: next.approval_id.clone(),
    };
    assert!(admin_socket::dispatch(&f.console, deny, "uid:0").await.ok);
    assert!(next.rx.try_recv().expect("denied").is_none());
    assert!(f.console.windows().is_empty());
    assert!(f.console.session(&f.id).expect("session").grants.is_empty());
    let log = audit(&f);
    let checks = events(&log, "break_glass");
    assert_eq!(
        checks
            .iter()
            .map(|e| e["outcome"].as_str().expect("outcome"))
            .collect::<Vec<_>>(),
        [
            "required", "required", "required", "rejected", "verified", "rejected"
        ]
    );
    assert_eq!(checks[4]["by"], info.by);
    assert_eq!(checks[4]["id"], id);
    assert_eq!(events(&log, "approve").len(), 1);
    let pushes = offline.take();
    assert_eq!(pushes.len(), 2);
    public.push_str(&format!(
        "{prompt}{}{}{pushes:?}{log:?}",
        ran.stdout, ran.stderr
    ));
    public.push_str(&std::fs::read_to_string(f.state.join(FILE)).expect("state"));
    public.push_str(&text(send(&f.console, get(&format!("/approvals/{id}"))).await).await);
    for secret in [CODE, BAD, SEED, &f.token, "up-value"] {
        assert!(!public.contains(secret));
    }
    server.abort();
}

#[tokio::test]
async fn simultaneous_checks_spend_one_step_across_ids_and_restarts() {
    let f = enabled(FULL);
    let a = held(start(&f, "GET", "/v1/a"));
    let b = held(start(&f, "GET", "/v1/b"));
    let (a, b) = tokio::join!(attempt(&f, &a, CODE), attempt(&f, &b, CODE));
    assert_ne!(a.ok, b.ok);
    let f = restart(f, || 59);
    let hold = held(start(&f, "GET", "/v1/c"));
    assert!(!attempt(&f, &hold, CODE).await.ok);
    let f = restart(f, || 58);
    let hold = held(start(&f, "GET", "/v1/d"));
    assert_eq!(
        attempt(&f, &hold, CODE).await.error,
        Some(ErrorKind::Failed)
    );
    let f = restart(f, || 60);
    let hold = held(start(&f, "GET", "/v1/e"));
    assert!(!attempt(&f, &hold, CODE).await.ok);
}

#[tokio::test]
async fn throttling_survives_restart_and_crosses_connections_and_requests() {
    let f = enabled(FULL);
    let hold = held(start(&f, "GET", "/v1/a"));
    for invalid in [BAD, "", "bad", " 46119246", "46119246 "] {
        assert!(!attempt(&f, &hold, invalid).await.ok);
    }
    let f = restart(f, || 59);
    let hold = held(start(&f, "GET", "/v1/b"));
    let reply = admin_socket::dispatch(&f.console, request(&hold.approval_id, CODE), "uid:1").await;
    assert!(!reply.ok);
    assert_eq!(events(&audit(&f), "break_glass")[5]["outcome"], "limited");
    let f = restart(f, || 119);
    let hold = held(start(&f, "GET", "/v1/c"));
    assert!(!attempt(&f, &hold, CODE).await.ok);
    assert_eq!(events(&audit(&f), "break_glass")[6]["outcome"], "rejected");
}

#[tokio::test]
async fn lost_state_audit_errors_and_cancellation_never_release() {
    for failure in ["state", "verification", "completion", "cancel", "kill"] {
        let f = enabled(FULL);
        let mut hold = held(start(&f, "GET", "/v1/a"));
        match failure {
            "state" => std::fs::remove_file(f.state.join(FILE)).expect("remove"),
            "verification" => f.console.audit.fail_next_sync(),
            "completion" => {
                lock(&f.console.inner).commit_hook = Some(Box::new(|stage, _, audit| {
                    if stage == quorum::Stage::Prepared {
                        audit.fail_next_append(0);
                    }
                }))
            }
            "cancel" => hold.rx.close(),
            _ => {
                f.console
                    .kill_switch(admin_api::SwitchAction::On, None, EMAIL)
                    .await
                    .expect("pause");
            }
        }
        let reply = attempt(&f, &hold, CODE).await;
        assert!(!reply.ok && !format!("{reply:?}").contains(CODE));
        assert!(!matches!(hold.rx.try_recv(), Ok(Some(_))));
        assert!(events(&audit(&f), "approve").is_empty());
        if failure == "verification" {
            assert!(!attempt(&f, &hold, CODE).await.ok);
        }
    }
}
