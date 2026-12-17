use super::*;
use crate::console::connections::Scope;

fn restart(mut f: Fix) -> Fix {
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    f
}

fn machine(c: &Console) -> (String, Zeroizing<String>) {
    let key = c
        .create_machine(EMAIL, "worker", "lab".into(), vec!["up".into()], 2, 365)
        .expect("machine");
    (c.machines()[0].id.clone(), key)
}

#[test]
fn ceiling_survives_edits_policy_checks_and_revocation_across_restarts() {
    let mut f = fixture(FULL);
    let (id, key) = machine(&f.console);
    let up = ["up".into()];
    let other = ["other".into()];
    for (services, hours) in [(&up[..], 0), (&up, 3), (&other, 1), (&[], 1)] {
        assert!(f.console.machine_session(&key, services, hours).is_err());
    }
    assert!(f.console.machine_session(&f.token, &up, 1).is_err());
    let token = f
        .console
        .machine_session(&key, &up, 2)
        .expect("within ceiling");
    let hold = held(
        f.console
            .start_request(&token, "GET", HOST, "/v1/a", "", b""),
    );
    let sid = &hold.session_id;
    assert!(f.console.take_reveal(sid, EMAIL).is_none());
    assert!(f.console.add_services(sid, EMAIL, &other).is_err());
    assert!(
        f.console
            .grant(sid, EMAIL, "other", None, Permission::Always)
            .is_err()
    );
    assert!(f.console.set_hours(sid, EMAIL, 3).is_err());
    f.console
        .change_machine(EMAIL, &id, "pause")
        .expect("pause");
    f = restart(f);
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert!(f.console.session(sid).expect("session").open);
    f.console
        .change_machine(EMAIL, &id, "resume")
        .expect("resume");
    let second = f
        .console
        .machine_session(&key, &up, 1)
        .expect("resume issued");
    f.console
        .change_machine(EMAIL, &id, "revoke")
        .expect("revoke");
    f = restart(f);
    assert!(f.console.change_machine(EMAIL, &id, "resume").is_err());
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert!(f.console.session(sid).expect("session").stopped);
    for token in [token, second] {
        assert!(matches!(
            f.console
                .start_request(&token, "GET", HOST, "/v1/a", "", b""),
            Start::Stop(_)
        ));
    }
    assert!(f.console.session(&f.id).expect("unrelated").open);
    let (new_id, _) = machine(&f.console);
    assert_ne!(new_id, id);
    assert!(f.console.machine_session(&key, &up, 1).is_err());
    assert_eq!(events(&audit(&f), "machine_change").len(), 3);
}

#[test]
fn expiry_is_absolute_and_an_expired_key_cannot_resume() {
    let mut f = fixture(FULL);
    let up = vec!["up".into()];
    for days in [0, 366] {
        assert!(
            f.console
                .create_machine(EMAIL, "build", "lab".into(), up.clone(), 1, days)
                .is_err()
        );
    }
    let (id, key) = machine(&f.console);
    let path = f.state.join("machines.json");
    let mut data: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("file")).expect("json");
    for expires in [unix_now() + 300, unix_now() - 1] {
        data["machines"][0]["created"] = json!(expires - 86400);
        data["machines"][0]["expires"] = json!(expires);
        data["machines"][0]["paused"] = json!(expires <= unix_now());
        write_private(&path, &serde_json::to_vec(&data).expect("serialize"));
        f = restart(f);
        assert!(f.console.machine_session(&key, &up, 1).is_err());
    }
    assert!(f.console.change_machine(EMAIL, &id, "resume").is_err());
}

#[test]
fn an_audit_failure_does_not_create_an_identity_or_session() {
    let f = fixture(FULL);
    f.console.audit.fail_next_append(0);
    assert!(
        f.console
            .create_machine(EMAIL, "worker", "lab".into(), vec!["up".into()], 1, 90)
            .is_err()
    );
    assert!(f.console.machines().is_empty());
    let (id, key) = machine(&f.console);
    f.console.audit.fail_next_append(0);
    assert!(f.console.machine_session(&key, &["up".into()], 1).is_err());
    assert_eq!(f.console.sessions().0.len(), 1);
    f.console
        .change_machine(EMAIL, &id, "pause")
        .expect("pause");
    f.console.audit.fail_next_append(0);
    assert!(f.console.change_machine(EMAIL, &id, "resume").is_err());
    assert!(f.console.machines()[0].paused);
    f.console.audit.fail_next_append(0);
    f.console
        .change_machine(EMAIL, &id, "revoke")
        .expect("revocation must remain possible");
    assert!(f.console.machines().is_empty());
}

#[test]
fn racing_revocation_leaves_no_live_machine_session() {
    let f = fixture(FULL);
    let (id, key) = machine(&f.console);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _ = f.console.machine_session(&key, &["up".into()], 1);
        });
        f.console
            .change_machine(EMAIL, &id, "revoke")
            .expect("revoke");
    });
    assert_eq!(f.console.sessions().0.len(), 1);
}

#[derive(Default)]
struct Capture(Mutex<Vec<Push>>);
impl Notifier for Capture {
    fn send(&self, push: Push) {
        lock(&self.0).push(push);
    }
}
fn capture(f: &mut Fix) -> Arc<Capture> {
    let notifier = Arc::new(Capture::default());
    Arc::get_mut(&mut f.console).expect("exclusive").notifier = Some(notifier.clone());
    notifier
}
fn scope() -> Option<Scope> {
    Some(Scope {
        vault: "lab".into(),
        services: vec!["other".into()],
        hours: 1,
    })
}

#[tokio::test]
async fn connect_needs_a_gated_decision_and_a_separate_one_use_secret() {
    let mut f = fixture(FULL);
    let notifier = capture(&mut f);
    let ticket = f.console.start_connection().expect("ticket");
    let id = &ticket.id;
    let path = format!("/connect/{id}");
    let approve = format!("{path}/approve");
    let html = text(send(&f.console, get(&path)).await).await;
    assert!(html.contains(&ticket.code));
    let csrf = csrf_for(&html, &approve);
    let body = format!("csrf={csrf}&service=lab/other&hours=1");
    for req in [
        post(&approve, false, true, &body),
        post(&approve, true, false, &body),
        post(&format!("{path}/deny"), true, true, &body),
    ] {
        assert_eq!(status(&f.console, req).await, StatusCode::FORBIDDEN);
    }
    assert!(
        f.console
            .poll_connection(id, &ticket.secret)
            .expect("waiting")
            .is_none()
    );
    f.console
        .decide_connection(id, EMAIL, scope())
        .expect("approval");
    assert!(f.console.decide_connection(id, EMAIL, None).is_err());
    assert!(f.console.poll_connection(id, &ticket.code).is_err());
    assert!(f.console.poll_connection(id, id).is_err());
    let token = f
        .console
        .poll_connection(id, &ticket.secret)
        .expect("redeem")
        .expect("token");
    assert!(f.console.poll_connection(id, &ticket.secret).is_err());
    assert_eq!(f.console.sessions().0.len(), 2);
    let stored = session_file(&f);
    assert_eq!(stored["sessions"][1]["services"], json!(["other"]));
    let log = format!("{:?}{:?}{stored}{html}", audit(&f), lock(&notifier.0));
    assert!(!log.contains(ticket.secret.as_str()) && !log.contains(token.as_str()));
}

#[tokio::test(start_paused = true)]
async fn an_approved_but_unclaimed_connection_expires_without_a_session() {
    let mut f = fixture(FULL);
    capture(&mut f);
    let ticket = f.console.start_connection().expect("ticket");
    f.console
        .decide_connection(&ticket.id, EMAIL, scope())
        .expect("approve");
    tokio::time::advance(Duration::from_secs(300)).await;
    assert!(
        f.console
            .poll_connection(&ticket.id, &ticket.secret)
            .is_err()
    );
    assert_eq!(f.console.sessions().0.len(), 1);
    assert_eq!(events(&audit(&f), "connect_expire").len(), 1);
}

#[tokio::test]
async fn machine_forms_bind_each_action_and_approver_and_default_to_ninety_days() {
    let f = fixture(FULL);
    let html = text(send(&f.console, get("/machines")).await).await;
    let csrf = csrf_for(&html, "/machines");
    let body = format!("csrf={csrf}&name=worker&service=lab/up&hours=1");
    assert_eq!(
        status(&f.console, post("/machines", true, true, &body)).await,
        StatusCode::OK
    );
    let machine = f.console.machines().remove(0);
    assert!((90 * 86400 - 5..=90 * 86400).contains(&(machine.expires - unix_now())));
    let base = format!("/machines/{}", machine.id);
    let html = text(send(&f.console, get("/machines")).await).await;
    let csrf = csrf_for(&html, &format!("{base}/pause"));
    let wrong = post(
        &format!("{base}/revoke"),
        true,
        true,
        &format!("csrf={csrf}"),
    );
    assert_eq!(status(&f.console, wrong).await, StatusCode::FORBIDDEN);
    for action in ["pause", "resume", "revoke"] {
        let html = text(send(&f.console, get("/machines")).await).await;
        let path = format!("{base}/{action}");
        let csrf = csrf_for(&html, &path);
        let req = || post(&path, true, true, &format!("csrf={csrf}"));
        assert_eq!(status(&f.console, req()).await, StatusCode::SEE_OTHER);
        assert_eq!(status(&f.console, req()).await, StatusCode::FORBIDDEN);
    }
    assert!(f.console.machines().is_empty());
}

#[test]
fn trust_reload_and_restart_invalidate_pending_redemptions() {
    let mut f = fixture(FULL);
    capture(&mut f);
    let key = f
        .console
        .create_machine(EMAIL, "build", "lab".into(), vec!["other".into()], 1, 90)
        .expect("key");
    let ticket = f.console.start_connection().expect("ticket");
    f.console
        .decide_connection(&ticket.id, EMAIL, scope())
        .expect("approve");
    std::fs::write(&f.config_path, REDUCED).expect("reduce");
    f.console.reload(EMAIL).expect("reload");
    assert!(
        f.console
            .poll_connection(&ticket.id, &ticket.secret)
            .is_err()
    );
    assert!(
        f.console
            .machine_session(&key, &["other".into()], 1)
            .is_err()
    );
    let ticket = f.console.start_connection().expect("ticket");
    f = restart(f);
    assert!(
        f.console
            .poll_connection(&ticket.id, &ticket.secret)
            .is_err()
    );
    assert_eq!(f.console.sessions().0.len(), 1);
}
