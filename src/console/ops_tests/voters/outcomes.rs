//! Votes, completed decisions and proxy outcomes are distinct audit records.

use super::*;

pub(super) fn approval(f: &Fix, id: &str, actor: &str) -> ApprovalView {
    let mut matching = f
        .console
        .approvals_for(actor)
        .into_iter()
        .filter(|v| v.id == id);
    let view = matching.next().expect("approval visible");
    assert!(matching.next().is_none(), "duplicate history entry");
    view
}

pub(super) fn terminal(log: &[Value], id: &str, event: &str, reason: &str) {
    let mut outcomes = log.iter().filter(|row| {
        row["id"] == id
            && matches!(
                row["event"].as_str(),
                Some(
                    "approval_cancelled"
                        | "approval_timeout"
                        | "proxy_forward"
                        | "proxy_deny"
                        | "proxy_rate_limited"
                        | "deny"
                )
            )
    });
    let row = outcomes.next().expect("terminal outcome");
    assert_eq!(row["event"], event);
    assert_eq!(row["reason"], reason);
    assert!(outcomes.next().is_none(), "duplicate terminal outcome");
}

#[test]
fn revoked_grants_and_removed_services_cancel_even_if_the_audit_fails() {
    for reason in ["grant_revoked", "service_removed", "audit_failure"] {
        let f = fixture(&protected().to_string());
        f.console
            .grant(&f.id, EMAIL, "up", None, Permission::Approval)
            .expect("grant");
        let mut hold = held(start(&f, "GET", "/v1/a"));
        let id = &hold.approval_id;
        f.console
            .approve(id, EMAIL, ApproveMode::Once)
            .expect("first vote");
        if reason == "audit_failure" {
            f.console.audit.fail_next_append(5);
        }
        if reason == "grant_revoked" {
            f.console
                .revoke_grant(&f.id, SECOND, "up", None)
                .expect("revoke");
        } else {
            f.console
                .remove_services(&f.id, SECOND, &["up".into()])
                .expect("remove");
        }
        assert!(hold.rx.try_recv().expect("cancelled").is_none());
        assert!(f.console.approve(id, SECOND, ApproveMode::Once).is_err());
        assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Cancelled);
        assert_eq!(f.console.metrics.denied.get(), 1);
        if reason != "audit_failure" {
            terminal(&audit(&f), id, "approval_cancelled", reason);
        }
    }
}

#[test]
fn invalid_and_expired_proofs_are_not_throttled_or_counted_twice() {
    let f = fixture(FULL);
    for reason in ["approval_mismatch", "approval_expired", "approval_expired"] {
        let mut hold = held(start(&f, "GET", "/v1/a"));
        let id = &hold.approval_id;
        f.console
            .approve(id, EMAIL, ApproveMode::Once)
            .expect("approve");
        let mut proof = hold.rx.try_recv().expect("decision").expect("proof");
        let supplied = if reason == "approval_expired" {
            proof.deadline = Instant::now();
            id.as_str()
        } else {
            "wrong"
        };
        let Err(stop) = f.console.release_request(supplied, proof) else {
            panic!("invalid proof accepted")
        };
        assert_eq!(stop.status, 403);
        assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Cancelled);
        terminal(&audit(&f), id, "proxy_deny", reason);
    }
    assert_eq!(f.console.metrics.approved.get(), 3);
    assert_eq!(f.console.metrics.denied.get(), 0);
    assert_eq!(f.console.metrics.timed_out.get(), 0);
}

#[test]
fn standing_access_requires_a_logged_vote_before_any_change() {
    for mode in [ApproveMode::Window { minutes: 5 }, ApproveMode::Remember] {
        let f = fixture(FULL);
        let mut hold = held(start(&f, "GET", "/v1/a"));
        let id = &hold.approval_id;
        let before = session_file(&f);
        f.console.audit.fail_next_append(5);
        assert!(f.console.approve(id, EMAIL, mode).is_err());
        assert!(matches!(
            hold.rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Waiting);
        assert_eq!(session_file(&f), before);
        assert!(f.console.session(&f.id).expect("session").grants.is_empty());
        assert!(f.console.windows().is_empty());
        assert_eq!(f.console.metrics.approved.get(), 0);
    }
}

#[test]
fn deadline_during_vote_write_settles_once_without_approving() {
    for mode in [
        ApproveMode::Once,
        ApproveMode::Window { minutes: 5 },
        ApproveMode::Remember,
    ] {
        let f = fixture(FULL);
        let mut hold = held(start(&f, "GET", "/v1/a"));
        let id = &hold.approval_id;
        lock(&f.console.inner)
            .pending
            .get_mut(id)
            .expect("waiting")
            .expire_during_vote = true;
        let err = f.console.approve(id, EMAIL, mode).expect_err("expired");
        assert_eq!(err.message(), "approval expired");
        assert!(matches!(
            hold.rx.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        f.console.note_timeout(id);
        assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::TimedOut);
        assert_eq!(f.console.metrics.timed_out.get(), 1);
        assert_eq!(f.console.metrics.approved.get(), 0);
        assert!(f.console.windows().is_empty());
        assert!(f.console.session(&f.id).expect("session").grants.is_empty());
        let log = audit(&f);
        let rows: Vec<_> = log
            .iter()
            .filter(|row| row["id"] == *id)
            .map(|row| row["event"].as_str().expect("event"))
            .collect();
        assert_eq!(
            rows,
            ["approval_request", "approval_vote", "approval_timeout"]
        );
    }
}

fn still_restricted(f: &Fix) {
    assert!(f.console.windows().is_empty());
    let hold = held(start(f, "GET", "/v1/a"));
    f.console
        .deny(&hold.approval_id, EMAIL)
        .expect("still prompts");
    assert!(matches!(start(f, "POST", "/v1/a"), Start::Stop(_)));
}

fn restricted_fixture(config: &str) -> Fix {
    let f = fixture(config);
    f.console
        .grant(&f.id, EMAIL, "up", Some("write".into()), Permission::Never)
        .expect("pre-existing restriction");
    f
}

fn verify_rollback(mut f: Fix, before: Value) {
    assert_eq!(session_file(&f), before);
    assert!(!f.state.join("sessions.tmp").exists());
    assert!(!f.state.join("sessions.rollback").exists());
    still_restricted(&f);
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert_eq!(session_file(&f), before);
    still_restricted(&f);
}

#[test]
fn a_failed_completion_append_after_quorum_never_authorizes_access() {
    for (mode, two) in [
        (ApproveMode::Once, false),
        (ApproveMode::Once, true),
        (ApproveMode::Window { minutes: 1 }, false),
        (ApproveMode::Remember, false),
    ] {
        let f = if two {
            restricted_fixture(&protected().to_string())
        } else {
            restricted_fixture(FULL)
        };
        let before = session_file(&f);
        let mut hold = held(start(&f, "GET", "/v1/a"));
        let id = &hold.approval_id;
        if two {
            f.console.approve(id, EMAIL, mode).expect("first vote");
        }
        lock(&f.console.inner).commit_hook = Some(Box::new(|stage, _, writer| {
            if stage == quorum::Stage::Prepared {
                writer.fail_next_append(0);
            }
        }));
        let err = f
            .console
            .approve(id, SECOND, mode)
            .expect_err("completion failed");
        assert_eq!(err.message(), "could not record decision");
        assert!(hold.rx.try_recv().expect("denial").is_none());
        assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Cancelled);
        assert_eq!(f.console.metrics.approved.get(), 0);
        let log = audit(&f);
        assert_eq!(events(&log, "approval_vote").len(), if two { 2 } else { 1 });
        terminal(&log, id, "approval_cancelled", "completion_audit_failed");
        for event in ["approve", "window_open", "proxy_forward"] {
            assert!(events(&log, event).is_empty());
        }
        assert_eq!(
            events(&log, "grant").len(),
            1,
            "only the pre-existing restriction"
        );
        verify_rollback(f, before);
    }
}

#[test]
fn expiry_during_preparation_completion_or_installation_leaves_no_standing_access() {
    use quorum::Stage::*;
    for (mode, pause) in [
        (ApproveMode::Remember, Prepared),
        (ApproveMode::Remember, Audited),
        (ApproveMode::Remember, Installed),
        (ApproveMode::Window { minutes: 1 }, Prepared),
        (ApproveMode::Window { minutes: 1 }, Audited),
    ] {
        let f = restricted_fixture(FULL);
        let before = session_file(&f);
        let mut hold = held(start(&f, "GET", "/v1/a"));
        let id = &hold.approval_id;
        lock(&f.console.inner).commit_hook = Some(Box::new(move |stage, pending, _| {
            if stage == pause {
                pending.deadline = Instant::now();
            }
        }));
        f.console.approve(id, EMAIL, mode).expect_err("expired");
        let log = audit(&f);
        assert_eq!(
            events(&log, "approve").len(),
            usize::from(pause != Prepared)
        );
        assert!(events(&log, "proxy_forward").is_empty());
        assert!(events(&log, "window_open").is_empty());
        assert_eq!(events(&log, "grant").len(), 1);
        assert_eq!(f.console.metrics.approved.get(), 0);
        if pause == Prepared {
            assert!(matches!(
                hold.rx.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ));
            assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::TimedOut);
            assert_eq!(events(&log, "approval_timeout").len(), 1);
        } else {
            assert!(hold.rx.try_recv().expect("cancelled").is_none());
            assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Cancelled);
            terminal(&log, id, "approval_cancelled", "approval_expired");
        }
        verify_rollback(f, before);
    }
}

#[test]
fn a_failed_final_rename_cancels_the_logged_decision() {
    let f = restricted_fixture(FULL);
    let before = session_file(&f);
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    let tmp = f.state.join("sessions.tmp");
    lock(&f.console.inner).commit_hook = Some(Box::new(move |stage, _, _| {
        if stage == quorum::Stage::Audited {
            std::fs::remove_file(&tmp).expect("force candidate rename failure");
        }
    }));
    f.console
        .approve(id, EMAIL, ApproveMode::Remember)
        .expect_err("publish");
    assert!(hold.rx.try_recv().expect("cancelled").is_none());
    assert_eq!(f.console.metrics.approved.get(), 0);
    let log = audit(&f);
    assert_eq!(events(&log, "approve").len(), 1);
    assert_eq!(events(&log, "grant").len(), 1);
    terminal(&log, id, "approval_cancelled", "remember_publish_failed");
    verify_rollback(f, before);
}

#[test]
fn interrupted_remember_is_never_exported_or_loaded_as_a_grant() {
    use std::os::unix::fs::PermissionsExt;
    for installed in [false, true] {
        let mut f = restricted_fixture(FULL);
        let before = session_file(&f);
        let live = f.state.join("sessions.json");
        let rollback = f.state.join("sessions.rollback");
        let temp = f.state.join("sessions.tmp");
        let hold = held(start(&f, "GET", "/v1/a"));
        f.console
            .approve(&hold.approval_id, EMAIL, ApproveMode::Remember)
            .expect("remember");
        assert_ne!(session_file(&f), before);
        drop(f.console);
        // Recreate a process death between the two renames, or after the
        // second rename but before the final liveness check.
        if !installed {
            std::fs::rename(&live, &temp).expect("abandoned candidate");
        }
        write_private(&rollback, before.to_string().as_bytes());
        assert_eq!(
            std::fs::metadata(&rollback)
                .expect("rollback")
                .permissions()
                .mode()
                & 0o077,
            0
        );
        let dir = crate::safe_file::open_dir(&f.state).expect("dir");
        assert!(sessions::SessionFile::snapshot(&dir).is_err());
        f.console = open(&f.state, &f.creds, &f.config_path).expect("recover");
        verify_rollback(f, before);
    }
}

#[test]
fn remember_retirement_serializes_other_session_writers() {
    use std::sync::{TryLockError, mpsc};

    let mut f = fixture(FULL);
    let revoke_id = f
        .console
        .create_session("other agent", EMAIL, "lab", &["up".into()], 2)
        .expect("second session");
    f.console
        .grant(&revoke_id, EMAIL, "up", None, Permission::Always)
        .expect("grant to revoke");
    let mut first = held(start(&f, "GET", "/v1/a"));
    let mut second = held(start_on(&f, OTHER, "GET", "/"));
    let (entered, retiring) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let timeout = Duration::from_secs(5);
    lock(&f.console.inner).sessions.before_retire = Some(Box::new(move || {
        entered.send(()).expect("retiring");
        paused.recv_timeout(timeout).expect("resume cleanup");
        None
    }));
    let console = &f.console;
    let (started, queued) = mpsc::channel();
    let signal_contention = || {
        assert!(matches!(
            console.inner.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        started.send(()).expect("writer ready");
    };
    std::thread::scope(|scope| {
        let a = scope.spawn(|| console.approve(&first.approval_id, EMAIL, ApproveMode::Remember));
        retiring
            .recv_timeout(timeout)
            .expect("paused before retirement");
        assert!(first.rx.try_recv().expect("first decision").is_some());
        assert!(f.state.join("sessions.rollback").exists());
        let b = scope.spawn(|| {
            signal_contention();
            console.revoke_grant(&revoke_id, EMAIL, "up", None)
        });
        let c = scope.spawn(|| {
            signal_contention();
            console.approve(&second.approval_id, SECOND, ApproveMode::Remember)
        });
        for _ in 0..2 {
            queued.recv_timeout(timeout).expect("writer waiting");
        }
        assert!(!b.is_finished() && !c.is_finished());
        resume.send(()).expect("resume");
        a.join().expect("first writer").expect("first remember");
        b.join().expect("revocation writer").expect("revocation");
        c.join().expect("second writer").expect("second remember");
    });
    assert!(second.rx.try_recv().expect("second decision").is_some());
    let log = audit(&f);
    assert_eq!(events(&log, "approve").len(), 2);
    assert_eq!(events(&log, "grant_revoke").len(), 1);
    assert!(events(&log, "approval_cancelled").is_empty());
    assert!(events(&log, "remember_cleanup_failed").is_empty());
    assert!(!f.state.join("sessions.rollback").exists());
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    assert!(
        f.console
            .session(&revoke_id)
            .expect("revoked session")
            .grants
            .is_empty()
    );
    forwarded(start(&f, "GET", "/v1/a"));
    forwarded(start_on(&f, OTHER, "GET", "/"));
}

#[tokio::test]
async fn retirement_failure_warns_without_rejecting_or_duplicate_decisions() {
    use sessions::CleanupFailure::{Sync, Unlink};
    for failure in [Unlink, Sync] {
        let mut f = restricted_fixture(&protected().to_string());
        let before = session_file(&f);
        let mut hold = held(start_on(&f, OTHER, "GET", "/"));
        let id = &hold.approval_id;
        lock(&f.console.inner).sessions.before_retire = Some(Box::new(move || Some(failure)));
        f.console
            .approve(id, EMAIL, ApproveMode::Remember)
            .expect("already committed");
        let proof = hold.rx.try_recv().expect("decision").expect("approved");
        assert!(f.console.release_request(id, proof).is_ok());
        assert!(f.console.approve(id, EMAIL, ApproveMode::Remember).is_err());
        assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Approved);
        assert_eq!(f.console.metrics.approved.get(), 1);
        assert_eq!(f.console.metrics.denied.get(), 0);
        let rollback = f.state.join("sessions.rollback");
        assert_eq!(rollback.exists(), failure == Unlink);
        let committed = session_file(&f);
        assert_ne!(committed, before);
        // A missing marker after a failed sync is not evidence of durability.
        let err = f
            .console
            .stop_session(&f.id, EMAIL)
            .expect_err("writes paused");
        assert_eq!(err.message(), "session recovery required");
        assert_eq!(session_file(&f), committed);
        assert_eq!(rollback.exists(), failure == Unlink);
        forwarded(start_on(&f, OTHER, "GET", "/"));
        let home = text(send(&f.console, get("/")).await).await;
        let detail = text(send(&f.console, get(&format!("/approvals/{id}"))).await).await;
        for page in [&home, &detail] {
            assert!(page.contains("Session writes paused") && page.contains(failure.reason()));
            assert!(page.contains(id) && page.contains("restart the console"));
        }
        let outside = text(send(&f.console, as_actor(get("/"), OUTSIDE)).await).await;
        assert!(!outside.contains(id));
        let log = audit(&f);
        let warnings = events(&log, "remember_cleanup_failed");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0]["id"], *id);
        assert_eq!(warnings[0]["reason"], failure.reason());
        assert_eq!(events(&log, "approve").len(), 1);
        assert_eq!(events(&log, "approval_vote").len(), 1);
        assert!(events(&log, "approval_cancelled").is_empty());
        let shown = format!("{home}{detail}{outside}{log:?}{}", err.message());
        for sensitive in [
            &f.token,
            "up-value",
            "other-value",
            "sessions.rollback",
            &f.state.to_string_lossy(),
        ] {
            assert!(!shown.contains(sensitive));
        }
        drop(f.console);
        f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
        assert!(!rollback.exists());
        assert_eq!(
            session_file(&f),
            if failure == Unlink { before } else { committed }
        );
        assert!(
            !text(send(&f.console, get("/")).await)
                .await
                .contains("Session writes paused")
        );
        assert!(matches!(start(&f, "POST", "/v1/a"), Start::Stop(_)));
        f.console
            .stop_session(&f.id, EMAIL)
            .expect("writes restored");
        assert!(f.console.session(&f.id).expect("session").stopped);
    }
}

#[test]
fn a_failed_remember_save_rolls_back_and_never_logs_success() {
    let f = fixture(FULL);
    let before = session_file(&f);
    let mut hold = held(start(&f, "GET", "/v1/a"));
    let id = &hold.approval_id;
    // Block just the temporary session file, not the audit log.
    std::fs::create_dir(f.state.join("sessions.tmp")).expect("block save");
    let err = f
        .console
        .approve(id, EMAIL, ApproveMode::Remember)
        .expect_err("save failed");
    assert_eq!(err.message(), "could not save the remembered grant");
    assert!(hold.rx.try_recv().expect("cancelled").is_none());
    assert_eq!(approval(&f, id, EMAIL).state, ApprovalState::Cancelled);
    assert_eq!(session_file(&f), before);
    assert!(f.console.session(&f.id).expect("session").grants.is_empty());
    assert!(f.console.windows().is_empty());
    assert_eq!(f.console.metrics.approved.get(), 0);
    let log = audit(&f);
    terminal(&log, id, "approval_cancelled", "remember_save_failed");
    assert_eq!(events(&log, "approval_vote").len(), 1);
    for event in ["approve", "grant", "window_open", "proxy_forward"] {
        assert!(events(&log, event).is_empty());
    }
    let shown = format!("{log:?}{}", err.message());
    for secret in [&f.token, "up-value", "sessions.tmp", "sessions.json"] {
        assert!(!shown.contains(secret));
    }
}
