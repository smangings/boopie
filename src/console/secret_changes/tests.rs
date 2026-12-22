use super::*;
use crate::admin_api::{Request, SwitchAction};
use crate::console::{OpenOpts, TrustConfig, admin_socket, router};
use crate::gate::APPROVER_HEADER;
use crate::push::Recorder;
use crate::secret_writer::Prepared;
use crate::testutil::{temp_dir, write_private};
use async_trait::async_trait;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Barrier;
use tower::ServiceExt;
use zeroize::Zeroizing;

const ORIGIN: &str = "https://example.com";
const OP: &str = "operator@example.com";
const REVIEW: &str = "review@example.com";
const VALUE: &str = "sentinel-input-never-display";
const ROUTE: &str = "/secret-changes";

#[derive(Clone, Default)]
struct Store {
    target: &'static str,
    commits: Arc<AtomicUsize>,
    hang: bool,
    fail_recheck: bool,
    recheck_barrier: Option<Arc<Barrier>>,
    commit_barrier: Option<Arc<Barrier>>,
}

#[async_trait]
impl SecretWriter for Store {
    fn age_key(&self, name: &str) -> String {
        format!("{}:{name}", self.target)
    }

    async fn prepare(&self, _: SecretAction, name: &str) -> Result<Box<dyn Prepared>, ()> {
        assert_eq!(name, "KEY");
        Ok(Box::new(self.clone()))
    }
}

#[async_trait]
impl Prepared for Store {
    async fn recheck(&mut self) -> Result<(), ()> {
        if let Some(barrier) = &self.recheck_barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        (!self.fail_recheck).then_some(()).ok_or(())
    }
    async fn commit(self: Box<Self>, value: &str) -> Result<(), ()> {
        assert!(value == VALUE || value.is_empty());
        self.commits.fetch_add(1, Ordering::SeqCst);
        if let Some(barrier) = &self.commit_barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        if self.hang {
            std::future::pending().await
        } else {
            Ok(())
        }
    }
}

struct Lab {
    console: Arc<Console>,
    store: Store,
    pushes: Arc<Recorder>,
    state: PathBuf,
}

impl Lab {
    fn new(approval: bool, hang: bool) -> Self {
        Self::with_store(
            approval,
            Store {
                hang,
                ..Default::default()
            },
        )
    }

    fn with_store(approval: bool, store: Store) -> Self {
        Self::open(approval, store, temp_dir("writer-state"))
    }

    fn open(approval: bool, store: Store, state: PathBuf) -> Self {
        let creds = temp_dir("writer-creds");
        let config = creds.join("trust.json");
        write_private(&config, br#"{"vaults":[]}"#);
        let mut opts = OpenOpts::new(ORIGIN, "proxy");
        let pushes = Arc::new(Recorder::default());
        opts.notifier = Some(pushes.clone());
        opts.config_path = Some(config.clone());
        let mut console = Console::open(
            TrustConfig::load(&config).expect("trust"),
            &state,
            &creds,
            opts,
        )
        .expect("console");
        let mut rule: Rule = serde_json::from_value(
            json!({"scope":"build", "names":["KEY"], "operators":[OP], "uids":[0], "max_age_days":{"KEY":2}}),
        )
        .expect("rule");
        if approval {
            rule.approvers = Approvers::try_from(vec![OP.into(), REVIEW.into()]).expect("voters");
        }
        Arc::get_mut(&mut console)
            .expect("sole owner")
            .writes
            .scopes
            .insert("build".into(), (rule, Box::new(store.clone())));
        console.writes.load_ages();
        Self {
            console,
            store,
            pushes,
            state,
        }
    }

    fn restart(self, target: &'static str) -> Self {
        drop(self.console);
        Self::open(
            false,
            Store {
                target,
                ..self.store
            },
            self.state,
        )
    }

    fn ages(&self) -> Value {
        let bytes = std::fs::read(self.state.join("secret-ages.json")).expect("ages");
        assert!(!String::from_utf8_lossy(&bytes).contains(VALUE));
        serde_json::from_slice(&bytes).expect("age metadata")
    }

    fn count(&self) -> usize {
        self.store.commits.load(Ordering::SeqCst)
    }

    fn audit(&self) -> String {
        let text = std::fs::read_to_string(self.state.join("audit.log")).expect("audit");
        assert!(!text.contains(VALUE));
        text
    }

    fn events(&self, name: &str) -> Vec<Value> {
        self.audit()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("audit record"))
            .filter(|row| row["event"] == name)
            .collect()
    }

    fn assert_outcome(&self, id: &str, expected: &str) {
        let outcomes = self
            .events("secret_change_outcome")
            .into_iter()
            .filter(|row| row["id"] == id)
            .collect::<Vec<_>>();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0]["outcome"], expected);
    }

    async fn waiting(
        &self,
    ) -> (
        String,
        std::pin::Pin<Box<impl Future<Output = StatusCode> + '_>>,
    ) {
        let token = csrf(&self.page(OP).await, ROUTE, 0);
        let form = format!("csrf={token}&name=KEY&action=rotate&scope=build&value={VALUE}");
        let mut submit = Box::pin(async move { self.post(OP, ROUTE, &form).await });
        tokio::select! { biased; _ = &mut submit => panic!("must wait"), _ = std::future::ready(()) => {} }
        let id = self
            .console
            .secret_vote_for(REVIEW)
            .expect("waiting for approval")
            .id;
        (id, submit)
    }

    async fn page(&self, who: &str) -> String {
        self.http(who, "/", None, true).await.1
    }

    async fn http(
        &self,
        who: &str,
        path: &str,
        body: Option<&str>,
        origin: bool,
    ) -> (StatusCode, String) {
        let mut builder = http::Request::builder().uri(path);
        if !who.is_empty() {
            builder = builder.header(APPROVER_HEADER, who);
        }
        if body.is_some() {
            builder = builder
                .method("POST")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Sec-Fetch-Site", "same-origin");
            if origin {
                builder = builder.header("Origin", ORIGIN);
            }
        }
        let req = builder
            .body(Full::new(Bytes::copy_from_slice(
                body.unwrap_or_default().as_bytes(),
            )))
            .expect("request");
        let resp = router(self.console.clone())
            .oneshot(req)
            .await
            .expect("reply");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let text = String::from_utf8(bytes.to_vec()).expect("text");
        assert!(!text.contains(VALUE));
        (status, text)
    }

    async fn post(&self, who: &str, path: &str, body: &str) -> StatusCode {
        self.http(who, path, Some(body), true).await.0
    }
}

fn csrf(page: &str, action: &str, index: usize) -> String {
    page.split(&format!("action=\"{action}\""))
        .nth(index + 1)
        .expect("form")
        .split_once("name=\"csrf\" value=\"")
        .expect("csrf")
        .1
        .split_once('"')
        .expect("token")
        .0
        .to_string()
}

fn request() -> Request {
    Request::SecretChange {
        change: SecretChange {
            action: SecretAction::Rotate,
            scope: Some("build".into()),
            name: "KEY".into(),
            value: Zeroizing::new(VALUE.into()),
        },
    }
}

#[tokio::test]
async fn web_write_is_masked_scoped_confirmed_and_one_use() {
    let lab = Lab::new(false, false);
    for actor in [REVIEW, "uid:0"] {
        assert!(!lab.page(actor).await.contains(ROUTE));
    }
    let page = lab.page(OP).await;
    assert!(
        page.contains("type=\"password\" name=\"value\" required autocomplete=\"new-password\"")
    );
    // A valid CSRF token alone is not write authority.
    let forged = lab.console.issue_csrf("secret-write:build", REVIEW);
    let body = format!("csrf={forged}&name=KEY&action=set&scope=build&value={VALUE}");
    assert_eq!(
        lab.post(REVIEW, ROUTE, &body).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(lab.count(), 0);
    let token = csrf(&page, ROUTE, 0);
    let form = format!("csrf={token}&name=KEY&action=set&scope=build&value={VALUE}");
    let input = boopie_console_server::input::ChangeSecretInput {
        form: boopie_console_server::types::Blob::new(form.clone()),
    };
    assert!(!format!("{input:?}").contains(VALUE));
    assert_eq!(
        lab.post(OP, ROUTE, &format!("{form}%ff")).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(lab.post("", ROUTE, &form).await, StatusCode::FORBIDDEN);
    assert_eq!(
        lab.http(OP, ROUTE, Some(&form), false).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(lab.post("uid:0", ROUTE, &form).await, StatusCode::FORBIDDEN);
    assert_eq!(lab.post(OP, ROUTE, &form).await, StatusCode::SEE_OTHER);
    assert_eq!(lab.post(OP, ROUTE, &form).await, StatusCode::FORBIDDEN);
    let delete = format!(
        "csrf={}&name=KEY&scope=build&action=delete",
        csrf(&page, ROUTE, 1)
    );
    assert_eq!(lab.post(OP, ROUTE, &delete).await, StatusCode::BAD_REQUEST);
    assert_eq!(lab.count(), 1);
    assert_eq!(
        lab.post(OP, ROUTE, &format!("{delete}&confirm=delete"))
            .await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(lab.count(), 2);
    assert!(!lab.page(OP).await.contains(VALUE));
    assert_eq!(lab.audit().matches("secret_change_intent").count(), 2);
}

#[tokio::test]
async fn approval_is_distinct_once_only_and_shared_across_surfaces() {
    let lab = Lab::new(true, false);
    let (id, submit) = lab.waiting().await;
    let pushes = lab.pushes.take();
    assert_eq!(pushes.len(), 1);
    assert!(!format!("{pushes:?}").contains(VALUE));
    assert!(!lab.page(OP).await.contains("Review secret change"));
    let page = lab.page(REVIEW).await;
    assert!(
        page.contains("Rotate")
            && page.contains("KEY")
            && page.contains("build")
            && page.contains(OP)
    );
    for actor in ["uid:0", "OPERATOR@example.com", "unknown"] {
        assert!(lab.console.decide_secret(&id, actor, true).is_err());
    }
    assert!(
        !admin_socket::dispatch(&lab.console, request(), "uid:0")
            .await
            .ok
    );
    let competing = format!(
        "csrf={}&name=KEY&action=set&scope=build&value={VALUE}",
        csrf(&lab.page(OP).await, ROUTE, 0)
    );
    assert_eq!(
        lab.post(OP, ROUTE, &competing).await,
        StatusCode::BAD_REQUEST
    );
    let busy = lab.events("secret_change_refused");
    assert_eq!(busy.len(), 2);
    assert!(busy.iter().all(|r| r["reason"] == "busy" && r["id"] != id));
    assert_eq!(lab.events("secret_change_requested").len(), 1);
    assert_eq!(
        lab.console.secret_vote_for(REVIEW).expect("original").id,
        id
    );
    assert_eq!(lab.count(), 0);
    let route = format!("{ROUTE}/{id}/decision");
    let decision = format!("decision=approve&csrf={}", csrf(&page, &route, 0));
    assert_eq!(
        lab.post(REVIEW, &route, &decision).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        lab.post(REVIEW, &route, &decision).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(submit.await, StatusCode::SEE_OTHER);
    assert_eq!(lab.count(), 1);
    lab.assert_outcome(&id, "applied");
    let log = lab.audit();
    for event in ["requested", "decision", "intent", "outcome"] {
        assert!(
            log.lines()
                .any(|line| line.contains(&id) && line.contains(&format!("secret_change_{event}")))
        );
    }
    assert!(
        !admin_socket::dispatch(&lab.console, request(), "uid:1")
            .await
            .ok
    );
}

#[tokio::test(start_paused = true)]
async fn socket_vote_denial_expiry_reload_and_pause_never_commit() {
    let lab = Lab::new(true, false);
    for mode in ["deny", "expire", "reload", "approved_then_reload", "pause"] {
        let submit = admin_socket::dispatch(&lab.console, request(), "uid:0");
        tokio::pin!(submit);
        tokio::select! { biased; _ = &mut submit => panic!("must wait"), _ = tokio::task::yield_now() => {} }
        let id = lab.console.secret_vote_for(REVIEW).expect("pending").id;
        match mode {
            "deny" => lab.console.decide_secret(&id, REVIEW, false).expect("deny"),
            "expire" => tokio::time::advance(Duration::from_secs(181)).await,
            "reload" | "approved_then_reload" => {
                if mode == "approved_then_reload" {
                    lab.console.decide_secret(&id, REVIEW, true).expect("vote");
                }
                lab.console.reload("test").expect("reload");
            }
            _ => {
                lab.console
                    .kill_switch(SwitchAction::On, None, OP)
                    .await
                    .expect("pause");
            }
        }
        assert!(lab.console.decide_secret(&id, REVIEW, true).is_err());
        assert!(!submit.await.ok);
        lab.assert_outcome(
            &id,
            match mode {
                "deny" => "denied",
                "expire" => "expired",
                _ => "cancelled",
            },
        );
    }
    assert_eq!(lab.count(), 0);
    assert!(!lab.state.join("secret-ages.json").exists());
    assert!(!lab.audit().contains("secret_change_intent"));
}

#[tokio::test]
async fn disconnect_while_waiting_or_rechecking_closes_only_that_request() {
    for approved in [false, true] {
        let barrier = Arc::new(Barrier::new(2));
        let lab = Lab::with_store(
            true,
            Store {
                recheck_barrier: Some(barrier.clone()),
                ..Default::default()
            },
        );
        let (id, mut submit) = lab.waiting().await;
        if approved {
            lab.console
                .decide_secret(&id, REVIEW, true)
                .expect("approve");
            tokio::select! {
                _ = &mut submit => panic!("must wait at recheck"),
                _ = barrier.wait() => {}
            }
        }
        drop(submit);
        assert!(lab.console.secret_vote_for(REVIEW).is_none());
        assert!(lab.console.decide_secret(&id, REVIEW, true).is_err());
        lab.assert_outcome(&id, "cancelled");
        let (next, submit) = lab.waiting().await;
        assert_ne!(next, id);
        lab.console
            .decide_secret(&next, REVIEW, false)
            .expect("deny");
        assert_eq!(submit.await, StatusCode::BAD_REQUEST);
        lab.assert_outcome(&next, "denied");
        assert_eq!(lab.count(), 0);
        assert!(lab.events("secret_change_intent").is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn disconnect_after_dispatch_preserves_the_commit_outcome() {
    for hang in [false, true] {
        let barrier = Arc::new(Barrier::new(2));
        let lab = Lab::with_store(
            true,
            Store {
                hang,
                commit_barrier: Some(barrier.clone()),
                ..Default::default()
            },
        );
        let (id, mut submit) = lab.waiting().await;
        lab.console
            .decide_secret(&id, REVIEW, true)
            .expect("approve");
        tokio::select! {
            _ = &mut submit => panic!("must wait at commit"),
            _ = barrier.wait() => {}
        }
        drop(submit);
        assert!(lab.events("secret_change_outcome").is_empty());
        assert!(lab.console.writes.slot.try_acquire().is_err());
        barrier.wait().await;
        let _slot = lab
            .console
            .writes
            .slot
            .acquire()
            .await
            .expect("commit finished");
        lab.assert_outcome(&id, if hang { "uncertain" } else { "applied" });
        assert_eq!(lab.state.join("secret-ages.json").exists(), !hang);
        assert_eq!(lab.count(), 1);
    }
}

#[tokio::test]
async fn recheck_failure_is_not_also_a_cancellation() {
    let lab = Lab::with_store(
        true,
        Store {
            fail_recheck: true,
            ..Default::default()
        },
    );
    let (id, submit) = lab.waiting().await;
    lab.console
        .decide_secret(&id, REVIEW, true)
        .expect("approve");
    assert_eq!(submit.await, StatusCode::BAD_REQUEST);
    lab.assert_outcome(&id, "refused");
    assert_eq!(lab.count(), 0);
}

#[tokio::test]
async fn web_and_socket_refusals_audit_only_safe_metadata() {
    let lab = Lab::new(false, false);
    let mut ids = HashSet::new();
    for (actor, scope, name, reason) in [
        (OP, VALUE, "KEY", "unknown_scope"),
        (REVIEW, "build", "KEY", "unauthorized"),
        (OP, "build", VALUE, "invalid_payload"),
        (OP, "build", "UNLISTED", "unauthorized"),
    ] {
        let csrf = lab
            .console
            .issue_csrf(&format!("secret-write:{scope}"), actor);
        let form = format!("csrf={csrf}&name={name}&action=set&scope={scope}&value={VALUE}");
        assert_eq!(lab.post(actor, ROUTE, &form).await, StatusCode::BAD_REQUEST);
        assert!(!lab.audit().contains(&csrf));
        let uid = if actor == OP { "uid:0" } else { "uid:1" };
        let req = Request::SecretChange {
            change: SecretChange {
                action: SecretAction::Set,
                scope: Some(scope.into()),
                name: name.into(),
                value: Zeroizing::new(VALUE.into()),
            },
        };
        let reply = admin_socket::dispatch(&lab.console, req, uid).await;
        assert!(!reply.ok && !format!("{reply:?}").contains(VALUE));
        let rows = lab.events("secret_change_refused");
        assert_eq!(rows.len(), ids.len() + 2);
        for (row, by) in rows.iter().rev().zip([uid, actor]) {
            assert_eq!(row["by"], by);
            assert_eq!(row["action"], "set");
            assert_eq!(row["reason"], reason);
            assert!(ids.insert(row["id"].as_str().expect("id").to_owned()));
        }
    }
    for (form, reason) in [
        (format!("csrf={VALUE}&action={VALUE}"), "invalid_form"),
        (
            format!("csrf={VALUE}&action=delete&scope=build&name=KEY"),
            "confirmation",
        ),
        (
            format!("csrf={VALUE}&action=set&scope=build&name=KEY&value={VALUE}"),
            "csrf",
        ),
    ] {
        assert!(lab.post(OP, ROUTE, &form).await.is_client_error());
        let rows = lab.events("secret_change_refused");
        assert_eq!(rows.len(), ids.len() + 1);
        let row = rows.last().expect("one refusal");
        assert_eq!(row["reason"], reason);
        assert!(ids.insert(row["id"].as_str().expect("id").to_owned()));
    }
    assert!(
        lab.events("secret_change_refused")
            .iter()
            .all(|r| r.get("scope").is_none() && r.get("name").is_none())
    );
    assert!(lab.pushes.take().is_empty());
    assert_eq!(lab.count(), 0);
    assert!(lab.events("secret_change_intent").is_empty());
}

#[tokio::test(start_paused = true)]
async fn failed_intent_blocks_the_store_and_a_timeout_is_never_retried() {
    let lab = Lab::new(false, true);
    let prior = json!({":KEY":{"changed":123,"reminded":true}});
    write_private(
        &lab.state.join("secret-ages.json"),
        prior.to_string().as_bytes(),
    );
    lab.console.writes.load_ages();
    let req = request();
    assert!(!format!("{req:?}").contains(VALUE));
    lab.console.audit.fail_next_sync();
    let refused = admin_socket::dispatch(&lab.console, req, "uid:0").await;
    assert!(!refused.ok && !format!("{refused:?}").contains(VALUE));
    assert_eq!(lab.count(), 0);
    let reply = admin_socket::dispatch(&lab.console, request(), "uid:0").await;
    assert!(!reply.ok && !format!("{reply:?}").contains(VALUE));
    assert_eq!(lab.count(), 1);
    assert!(lab.audit().contains("uncertain"));
    assert_eq!(lab.ages(), prior);
    assert!(lab.page(OP).await.contains("Overdue"));
}

#[tokio::test]
async fn rotation_clock_is_shared_across_surfaces_and_restarts() {
    const DAY: u64 = 86400;
    let lab = Lab::new(false, false);
    let page = lab.page(OP).await;
    assert!(page.contains("<td>—</td><td>2</td><td>Unknown</td>"));
    let token = csrf(&page, ROUTE, 0);
    let form = format!("csrf={token}&name=KEY&action=set&scope=build&value={VALUE}");
    assert_eq!(lab.post(OP, ROUTE, &form).await, StatusCode::SEE_OTHER);
    let changed = lab.ages()[":KEY"]["changed"].as_u64().expect("set time");
    assert!(
        lab.page(OP)
            .await
            .contains("<td>0</td><td>2</td><td>Not due</td>")
    );
    assert!(!lab.page(REVIEW).await.contains("<code>KEY</code>"));
    assert!(!lab.audit().contains(&token));
    assert!(!lab.ages().to_string().contains(&token));
    lab.console.remind_secret_ages(changed - 1);
    lab.console.remind_secret_ages(changed + 2 * DAY - 1);
    assert!(lab.pushes.take().is_empty());
    lab.console.remind_secret_ages(changed + 2 * DAY);
    lab.console.remind_secret_ages(changed + 3 * DAY);
    let pushes = lab.pushes.take();
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0].click.as_deref(), Some("https://example.com/"));
    for hidden in [VALUE, &token, "KEY", "build", OP] {
        assert!(!format!("{pushes:?}").contains(hidden));
    }
    let lab = lab.restart("");
    lab.console.remind_secret_ages(changed + 4 * DAY);
    assert!(lab.pushes.take().is_empty());
    assert!(
        admin_socket::dispatch(&lab.console, request(), "uid:0")
            .await
            .ok
    );
    let rotated = lab.ages()[":KEY"]["changed"]
        .as_u64()
        .expect("rotation time");
    lab.console.remind_secret_ages(rotated + 2 * DAY);
    assert_eq!(lab.pushes.take().len(), 1);
    let delete = format!(
        "csrf={}&name=KEY&scope=build&action=delete&confirm=delete",
        csrf(&lab.page(OP).await, ROUTE, 1)
    );
    assert_eq!(lab.post(OP, ROUTE, &delete).await, StatusCode::SEE_OTHER);
    assert_eq!(lab.ages(), json!({}));
    let lab = lab.restart("");
    assert!(lab.page(OP).await.contains("<td>Unknown</td>"));
    lab.console.remind_secret_ages(rotated + 10 * DAY);
    assert!(lab.pushes.take().is_empty());
    let form = format!(
        "csrf={}&name=KEY&action=set&scope=build&value={VALUE}",
        csrf(&lab.page(OP).await, ROUTE, 0)
    );
    assert_eq!(lab.post(OP, ROUTE, &form).await, StatusCode::SEE_OTHER);
    assert_eq!(lab.ages()[":KEY"]["reminded"], false);
    let lab = lab.restart("remapped");
    assert!(lab.page(OP).await.contains("<td>Unknown</td>"));
    lab.console.remind_secret_ages(rotated + 10 * DAY);
    assert!(lab.pushes.take().is_empty());
}

#[tokio::test]
async fn grouped_reminder_needs_a_notifier_and_respects_distinct_targets() {
    let mut lab = Lab::new(false, false);
    let console = Arc::get_mut(&mut lab.console).expect("unique");
    console.notifier = None;
    let rule = serde_json::from_value(json!({
        "scope":"other", "names":["KEY","UNLIMITED"],
        "operators":[REVIEW], "max_age_days":{"KEY":3}
    }))
    .expect("rule");
    console.writes.scopes.insert(
        "other".into(),
        (
            rule,
            Box::new(Store {
                target: "second",
                ..Default::default()
            }),
        ),
    );
    let stamps = json!({
        ":KEY":{"changed":1,"reminded":false},
        "second:KEY":{"changed":2,"reminded":false},
        "second:UNLIMITED":{"changed":3,"reminded":false}
    });
    write_private(
        &lab.state.join("secret-ages.json"),
        stamps.to_string().as_bytes(),
    );
    console.writes.load_ages();
    console.housekeeping();
    assert_eq!(lab.ages(), stamps);
    let page = lab.page(OP).await;
    assert!(page.contains("<td>2</td><td>Overdue</td>"));
    assert!(!page.contains("UNLIMITED"));
    let other = lab.page(REVIEW).await;
    assert!(other.contains("<td>3</td><td>Overdue</td>") && other.contains("No limit"));
    assert!(!other.contains("Manage secrets: build"));
    Arc::get_mut(&mut lab.console).expect("unique").notifier = Some(lab.pushes.clone());
    lab.console.housekeeping();
    lab.console.housekeeping();
    assert_eq!(lab.pushes.take().len(), 1);
    let saved = lab.ages();
    assert_eq!(saved[":KEY"]["reminded"], true);
    assert_eq!(saved["second:KEY"]["reminded"], true);
    assert_eq!(saved["second:UNLIMITED"]["reminded"], false);
    assert_eq!(lab.count(), 0);
}

#[tokio::test]
async fn metadata_failure_does_not_change_the_outcome_or_repeat_a_store_write() {
    let lab = Lab::new(false, false);
    let file = lab.state.join("secret-ages.json");
    std::fs::create_dir(&file).expect("obstruct rename");
    let reply = admin_socket::dispatch(&lab.console, request(), "uid:0").await;
    assert!(reply.ok && !format!("{reply:?}").contains(VALUE));
    assert_eq!(lab.events("secret_change_outcome")[0]["outcome"], "applied");
    assert!(lab.page(OP).await.contains("Not due"));
    std::fs::remove_dir(file).expect("unblock");
    lab.console.housekeeping();
    assert_eq!(lab.ages()[":KEY"]["reminded"], false);
    assert_eq!(lab.count(), 1);
}

#[tokio::test]
async fn untrusted_or_invalid_age_state_never_claims_freshness() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new(false, false);
    let path = lab.state.join("secret-ages.json");
    let original = br#"{":OTHER":{"changed":1,"reminded":false}}"#;
    write_private(&path, original);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("unsafe");
    let lab = lab.restart("");
    assert!(
        admin_socket::dispatch(&lab.console, request(), "uid:0")
            .await
            .ok
    );
    lab.console.housekeeping();
    assert_eq!(std::fs::read(&path).expect("preserved"), original);
}

#[tokio::test]
async fn invalid_age_data_is_unknown_and_symlinks_are_not_replaced() {
    use std::os::unix::fs::symlink;
    let mut lab = Lab::new(false, false);
    let file = lab.state.join("secret-ages.json");
    let stamp = r#"{"changed":1,"reminded":false}"#;
    for bytes in [
        VALUE.to_string(),
        format!(r#"{{":KEY":{stamp},":KEY":{stamp}}}"#),
        json!({":KEY":{"changed":u64::MAX,"reminded":false}}).to_string(),
        json!({":KEY":{"changed":0,"reminded":false}}).to_string(),
        json!({":KEY":[1,false]}).to_string(),
        json!({":KEY":{"changed":1,"reminded":false,"unexpected":VALUE}}).to_string(),
        " ".repeat(2 * 1024 * 1024 + 1),
    ] {
        write_private(&file, bytes.as_bytes());
        lab = lab.restart("");
        assert!(lab.page(OP).await.contains("<td>Unknown</td>"));
        lab.console.housekeeping();
        assert!(lab.pushes.take().is_empty());
    }
    let outside = lab.state.join("outside");
    write_private(&outside, format!(r#"{{":KEY":{stamp}}}"#).as_bytes());
    std::fs::remove_file(&file).expect("remove");
    symlink(&outside, &file).expect("link");
    let lab = lab.restart("");
    assert!(lab.page(OP).await.contains("<td>Unknown</td>"));
    assert!(
        admin_socket::dispatch(&lab.console, request(), "uid:0")
            .await
            .ok
    );
    assert!(file.is_symlink());
    assert!(
        std::fs::read_to_string(outside)
            .expect("untouched")
            .contains(stamp)
    );
}

#[test]
fn age_limits_require_distinct_names_and_bounded_integer_days() {
    for limits in [
        r#"{"KEY":1,"KEY":2}"#,
        r#"{"KEY":0}"#,
        r#"{"KEY":-1}"#,
        r#"{"KEY":1.5}"#,
        r#"{"KEY":3651}"#,
        "null",
        "[]",
    ] {
        let rule = format!(r#"{{"scope":"build","names":["KEY"],"max_age_days":{limits}}}"#);
        assert!(serde_json::from_str::<Rule>(&rule).is_err());
    }
}
