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
