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
use tower::ServiceExt;
use zeroize::Zeroizing;

const ORIGIN: &str = "https://example.com";
const OP: &str = "operator@example.com";
const REVIEW: &str = "review@example.com";
const VALUE: &str = "sentinel-input-never-display";
const ROUTE: &str = "/secret-changes";

#[derive(Clone, Default)]
struct Store {
    commits: Arc<AtomicUsize>,
    hang: bool,
}

#[async_trait]
impl SecretWriter for Store {
    async fn prepare(&self, _: SecretAction, name: &str) -> Result<Box<dyn Prepared>, ()> {
        assert_eq!(name, "KEY");
        Ok(Box::new(self.clone()))
    }
}

#[async_trait]
impl Prepared for Store {
    async fn recheck(&mut self) -> Result<(), ()> {
        Ok(())
    }
    async fn commit(self: Box<Self>, value: &str) -> Result<(), ()> {
        assert!(value == VALUE || value.is_empty());
        self.commits.fetch_add(1, Ordering::SeqCst);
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
        let state = temp_dir("writer-state");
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
        let store = Store {
            hang,
            ..Default::default()
        };
        let mut rule: Rule =
            serde_json::from_value(json!({"scope":"build", "operators":[OP], "uids":[0]}))
                .expect("rule");
        if approval {
            rule.approvers = Approvers::try_from(vec![OP.into(), REVIEW.into()]).expect("voters");
        }
        Arc::get_mut(&mut console)
            .expect("sole owner")
            .writes
            .scopes
            .insert("build".into(), (rule, Box::new(store.clone())));
        Self {
            console,
            store,
            pushes,
            state,
        }
    }

    fn count(&self) -> usize {
        self.store.commits.load(Ordering::SeqCst)
    }

    fn audit(&self) -> String {
        let text = std::fs::read_to_string(self.state.join("audit.log")).expect("audit");
        assert!(!text.contains(VALUE));
        text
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
    assert_eq!(lab.post(REVIEW, ROUTE, &body).await, StatusCode::BAD_REQUEST);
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
    let page = lab.page(OP).await;
    let form = format!(
        "csrf={}&name=KEY&action=rotate&scope=build&value={VALUE}",
        csrf(&page, ROUTE, 0)
    );
    let submit = lab.post(OP, ROUTE, &form);
    tokio::pin!(submit);
    tokio::select! { biased; _ = &mut submit => panic!("must wait"), _ = tokio::task::yield_now() => {} }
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
    let id = lab.console.secret_vote_for(REVIEW).expect("pending").id;
    for actor in ["uid:0", "OPERATOR@example.com", "unknown"] {
        assert!(lab.console.decide_secret(&id, actor, true).is_err());
    }
    assert!(
        !admin_socket::dispatch(&lab.console, request(), "uid:0")
            .await
            .ok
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
    }
    assert_eq!(lab.count(), 0);
    assert!(!lab.audit().contains("secret_change_intent"));
}

#[tokio::test(start_paused = true)]
async fn failed_intent_blocks_the_store_and_a_timeout_is_never_retried() {
    let lab = Lab::new(false, true);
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
}
