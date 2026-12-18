use super::*;
use crate::push::Recorder;

const SECOND: &str = "b@example.com";

fn trust() -> Value {
    let mut trust: Value = serde_json::from_str(FULL).expect("base");
    let vault = &mut trust["vaults"][0];
    vault["approvers"] = json!([EMAIL]);
    vault["session_templates"] = json!([{
        "name":"review", "services":["up", "other"], "hours":3,
        "grants":[{"service":"up","permission":"never"},
                  {"service":"up","tool":"read","permission":"always"}]
    }, {"name":"basic", "services":["other"], "hours":1}]);
    let service = &mut vault["services"][0];
    service["tools"].as_array_mut().expect("tools").push(
        json!({"name":"sensitive","methods":["GET"],"path":"/v1/private","permission":"always"}),
    );
    service["rules"]
        .as_array_mut()
        .expect("rules")
        .push(json!({"name":"public","path":"/outside","action":"allow"}));
    trust
}

#[test]
fn validates_named_objects_bounds_and_references_without_echoing_bad_input() {
    let base = trust();
    let template = &base["vaults"][0]["session_templates"][0];
    for (field, value) in [
        ("name", json!("bad private-value")),
        ("name", json!("basic")),
        ("hours", json!(0)),
        ("hours", json!(2161)),
        ("hours", json!(1.5)),
        ("services", json!([])),
        ("services", json!(["up", "up"])),
        ("services", json!(["other"])),
        ("services", json!(["private-value"])),
        ("services", json!(vec!["up"; 33])),
        ("credential", json!("private-value")),
        ("grants", json!(vec![&template["grants"][0]; 65])),
        (
            "grants",
            json!([{"service":"up","tool":null,"permission":"always"}]),
        ),
        (
            "grants",
            json!([{"service":"up","tool":"private-value","permission":"never"}]),
        ),
        (
            "grants",
            json!([{"service":"up","permission":"private-value"}]),
        ),
        (
            "grants",
            json!([{"service":"up","permission":"always","basis":"private-value"}]),
        ),
        ("grants", json!([["up", "read", "always"]])),
        (
            "grants",
            json!([{"service":"up", "permission":{"always":null}}]),
        ),
        (
            "grants",
            json!([{"service":"up","permission":"never"},{"service":"up","permission":"always"}]),
        ),
    ] {
        let mut bad = base.clone();
        bad["vaults"][0]["session_templates"][0][field] = value;
        let error = TrustConfig::parse(bad.to_string().as_bytes()).expect_err(field);
        assert!(error.contains("session_templates") && !error.contains("private-value"));
    }
    for raw in [
        "null",
        r#"[["name",["up"],1,[]]]"#,
        r#"[{"name":"a","name":"b","services":["up"],"hours":1}]"#,
    ] {
        let invalid = FULL.replacen(
            "\"services\":",
            &format!("\"session_templates\":{raw},\"services\":"),
            1,
        );
        assert!(TrustConfig::parse(invalid.as_bytes()).is_err());
    }
    let mut many = base;
    many["vaults"][0]["session_templates"] = Value::Array(
        (0..65)
            .map(|i| json!({"name": i.to_string(), "services":["up"], "hours":2160}))
            .collect(),
    );
    assert!(TrustConfig::parse(many.to_string().as_bytes()).is_err());
    many["vaults"][0]["session_templates"]
        .as_array_mut()
        .expect("templates")
        .pop();
    TrustConfig::parse(many.to_string().as_bytes()).expect("at limit");
}

async fn form(c: &Arc<Console>) -> String {
    let page = text(send(c, get("/session/new")).await).await;
    let section = page.split_once("<h3>review</h3>").expect("template").1;
    assert!(section.contains(r#"name="template" value="lab/review""#));
    format!(
        "csrf={}&template=lab%2Freview",
        csrf_for(section, "/sessions")
    )
}

async fn issue(c: &Arc<Console>) -> (String, String) {
    let fields = form(c).await;
    let result = send(c, post("/sessions", true, true, &fields)).await;
    assert_eq!(result.status(), StatusCode::SEE_OTHER);
    let location = result.headers()[header::LOCATION]
        .to_str()
        .expect("location")
        .to_owned();
    let id = location
        .strip_prefix("/sessions/")
        .and_then(|s| s.strip_suffix("/token"))
        .expect("token route");
    let page = text(send(c, get(&location)).await).await;
    let token = page
        .split_once("<code>")
        .and_then(|(_, s)| s.split_once("</code>"))
        .expect("one-time reveal")
        .0;
    assert_eq!(token.len(), 64);
    assert!(!text(result).await.contains(token));
    assert_eq!(
        status(c, post("/sessions", true, true, &fields)).await,
        StatusCode::FORBIDDEN
    );
    (id.to_owned(), token.to_owned())
}

fn check(c: &Console, token: &str, method: &str, path: &str) -> Outcome {
    c.check_call(token, "check", method, HOST, path)
        .ok()
        .expect("session")
        .outcome
}

#[tokio::test]
async fn template_issuance_keeps_the_token_on_the_single_reveal_page() {
    let mut f = fixture(&trust().to_string());
    let pushes = Arc::new(Recorder::default());
    Arc::get_mut(&mut f.console).expect("single owner").notifier = Some(pushes.clone());
    let c = &f.console;
    let mut public = text(send(c, get("/session/new")).await).await;
    for label in [
        "Vault lab · expires in 3 h",
        "whole-service grant: Never",
        "read · grant: Always allow",
        "other</strong> · inherited: Needs approval",
        "allow rules",
    ] {
        assert!(public.contains(label));
    }
    let (id, token) = issue(c).await;
    assert!(pushes.take().is_empty());
    let stored = std::fs::read_to_string(f.state.join("sessions.json")).expect("state");
    let file: Value = serde_json::from_str(&stored).expect("session file");
    let row = &file["sessions"][1];
    assert_eq!(row["label"], "review");
    assert_eq!(row["started_by"], EMAIL);
    assert_eq!(row["services"], json!(["up", "other"]));
    assert_eq!(
        row["ends_unix"].as_u64().expect("expiry") - row["created_unix"].as_u64().expect("created"),
        10800
    );
    assert!(!stored.contains(&token));
    assert_eq!(row["token_hash"], sessions::hash_token(&token));
    let pending = held(c.start_request(&token, "GET", OTHER, "/", "", b""));
    let notices = pushes.take();
    assert_eq!(notices.len(), 1);
    public.push_str(&format!("{notices:?}"));
    for path in [
        "/".into(),
        "/sessions".into(),
        "/activity".into(),
        format!("/approvals/{}", pending.approval_id),
        format!("/sessions/{id}"),
        format!("/sessions/{id}/token"),
    ] {
        public.push_str(&text(send(c, get(&path)).await).await);
    }
    let bad = format!("{}&credential={token}", form(c).await);
    let error = send(c, post("/sessions", true, true, &bad)).await;
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    public.push_str(&text(error).await);
    let log = audit(&f);
    for event in ["session_authorized", "session_create"] {
        let matching: Vec<_> = events(&log, event)
            .into_iter()
            .filter(|e| e["id"] == id)
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0]["template"], "review");
        assert_eq!(
            matching[0]["grants"],
            trust()["vaults"][0]["session_templates"][0]["grants"]
        );
    }
    public.push_str(&format!("{log:?}"));
    for secret in [
        &token,
        &sessions::hash_token(&token),
        &f.token,
        "up-value",
        "other-value",
    ] {
        assert!(!public.contains(secret));
    }
}

#[test]
fn template_process_logs_exclude_tokens_and_credential_values() {
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "template_issuance_keeps_the_token",
            "template_reload_rechecks",
            "--nocapture",
        ])
        .output()
        .expect("run issuance tests");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("2 passed"));
    for stream in [output.stdout, output.stderr] {
        let text = String::from_utf8_lossy(&stream);
        for secret in ["up-value", "other-value", "private-value"] {
            assert!(!text.contains(secret));
        }
        assert!(
            !stream
                .windows(64)
                .any(|w| w.iter().all(u8::is_ascii_hexdigit))
        );
    }
}

#[tokio::test]
async fn template_reload_rechecks_the_snapshot_and_preserves_existing_policy_bindings() {
    let mut config = trust();
    let mut f = fixture(&config.to_string());
    let (id, token) = issue(&f.console).await;
    let stale = form(&f.console).await;
    let reload = |c: &Console, new: &Value| {
        std::fs::write(&f.config_path, new.to_string()).expect("write config");
        c.reload(EMAIL)
    };
    let mut bad = config.clone();
    bad["vaults"][0]["session_templates"][0]["token"] = json!("private-value");
    let error = reload(&f.console, &bad).expect_err("extra field");
    assert!(!error.message().contains("private-value"));
    assert!(!format!("{:?}", audit(&f)).contains("private-value"));
    assert_eq!(lock(&f.console.inner).trust_revision, 0);
    config["vaults"][0]["session_templates"][0]["hours"] = json!(24);
    config["vaults"][0]["session_templates"][0]["grants"] = json!([]);
    assert!(
        reload(&f.console, &config)
            .expect("template edit")
            .sessions_changed
            .is_empty()
    );
    assert_eq!(
        status(&f.console, post("/sessions", true, true, &stale)).await,
        StatusCode::FORBIDDEN
    );
    assert!(
        f.console
            .create_template_session(EMAIL, "lab", "review", 0)
            .is_err()
    );
    drop(f.console);
    f.console = open(&f.state, &f.creds, &f.config_path).expect("restart");
    let c = &f.console;
    assert_eq!(check(c, &token, "GET", "/v1/items"), Outcome::Allow);
    for (method, path) in [
        ("POST", "/v1/items"),
        ("GET", "/v1/private"),
        ("GET", "/outside"),
    ] {
        assert_eq!(check(c, &token, method, path), Outcome::Deny);
    }
    let (_, next) = issue(c).await;
    assert_eq!(check(c, &next, "GET", "/v1/items"), Outcome::Approval);
    assert_eq!(check(c, &next, "GET", "/outside"), Outcome::Allow);
    config["vaults"][0]["services"][0]["tools"][0]["path"] = json!("/v2/*");
    reload(c, &config).expect("service changed");
    assert_eq!(check(c, &token, "GET", "/v2/items"), Outcome::Deny);
    c.revoke_grant(&id, EMAIL, "up", None).expect("editable");
    assert_eq!(check(c, &token, "GET", "/v2/items"), Outcome::Approval);
    c.stop_session(&id, EMAIL).expect("stop");
    assert_eq!(check(c, &token, "GET", "/v2/items"), Outcome::Deny);
}

#[tokio::test]
async fn selector_is_bound_to_actor_vault_name_and_form_kind() {
    let mut config = trust();
    let mut second = config["vaults"][0].clone();
    second["name"] = json!("second");
    config["vaults"]
        .as_array_mut()
        .expect("vaults")
        .push(second);
    let f = fixture(&config.to_string());
    let c = &f.console;
    let other = |mut req: HttpRequest<RequestBody>| {
        req.headers_mut()
            .insert(APPROVER_HEADER, SECOND.parse().expect("actor"));
        req
    };
    assert!(
        !text(send(c, other(get("/session/new"))).await)
            .await
            .contains("lab/review")
    );
    assert!(
        c.create_template_session(SECOND, "lab", "review", 0)
            .is_err()
    );
    let body = form(c).await;
    for extra in [
        "hours=1",
        "service=lab/up",
        "label=other",
        "tokens=1",
        "template=lab/basic",
        "csrf=duplicate",
        "grant=always",
    ] {
        assert_eq!(
            status(c, post("/sessions", true, true, &format!("{body}&{extra}"))).await,
            StatusCode::BAD_REQUEST
        );
    }
    for req in [
        post("/sessions", false, true, &body),
        post("/sessions", true, false, &body),
        other(post("/sessions", true, true, &body)),
    ] {
        assert_eq!(status(c, req).await, StatusCode::FORBIDDEN);
    }
    for target in ["second/review", "lab/basic", "lab/unknown"] {
        let forged = form(c).await.replace("lab%2Freview", target);
        assert_eq!(
            status(c, post("/sessions", true, true, &forged)).await,
            StatusCode::FORBIDDEN
        );
    }
    let page = text(send(c, get("/session/new")).await).await;
    let csrf = csrf_for(&page, "/sessions");
    let forged = format!("csrf={csrf}&template=lab/review");
    assert_eq!(
        status(c, post("/sessions", true, true, &forged)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(c.sessions().0.len(), 1);
}

#[tokio::test]
async fn failed_issuance_never_publishes_a_session_or_a_reveal() {
    let f = fixture(&trust().to_string());
    let c = &f.console;
    let state = || std::fs::read(f.state.join("sessions.json")).expect("state");
    let before = state();
    for fault in ["audit", "storage", "paused"] {
        let body = form(c).await;
        match fault {
            "audit" => c.audit.fail_next_append(0),
            "storage" => std::fs::create_dir(f.state.join("sessions.tmp")).expect("block write"),
            _ => {
                std::fs::remove_dir(f.state.join("sessions.tmp")).expect("restore writes");
                c.kill_switch(admin_api::SwitchAction::On, None, EMAIL)
                    .await
                    .expect("pause");
            }
        }
        let result = send(c, post("/sessions", true, true, &body)).await;
        assert_ne!(result.status(), StatusCode::SEE_OTHER);
        assert!(!result.headers().contains_key(header::LOCATION));
        assert_eq!(lock(&c.inner).sessions.list().len(), 1);
        assert!(lock(&c.inner).reveals.is_empty());
        if fault != "paused" {
            assert_eq!(state(), before);
        }
    }
    assert_eq!(events(&audit(&f), "session_create_failed").len(), 1);
}

#[tokio::test]
async fn standing_limits_expiry_and_other_issuers_are_preserved() {
    let f = super::break_glass::enabled(&trust().to_string());
    assert!(
        f.console
            .create_template_session(EMAIL, "lab", "review", 0)
            .is_err()
    );
    assert!(
        !text(send(&f.console, get("/session/new")).await)
            .await
            .contains("Create lab/review")
    );
    let id = f
        .console
        .create_template_session(EMAIL, "lab", "basic", 0)
        .expect("no standing grant");
    assert!(f.console.take_reveal(&id, SECOND).is_none());
    let mut config = trust();
    let vault = &mut config["vaults"][0];
    vault["session_spend"] = json!({"tokens":100});
    vault["services"][1]["spend"] = json!({});
    vault["services"][0]["two_person"] = json!(true);
    vault["approvers"] = json!([EMAIL, SECOND]);
    let f = fixture(&config.to_string());
    let c = &f.console;
    let (id, token) = issue(c).await;
    assert_eq!(check(c, &token, "GET", "/v1/items"), Outcome::Approval);
    let saved: Value =
        serde_json::from_slice(&std::fs::read(f.state.join("sessions.json")).expect("state"))
            .expect("session file");
    assert_eq!(saved["sessions"][1]["spend"]["limits"]["tokens"], 100);
    lock(&c.inner)
        .sessions
        .update(&id, |s| {
            s.ends_unix = unix_now();
            Ok(())
        })
        .expect("expire");
    assert_eq!(check(c, &token, "GET", "/v1/items"), Outcome::Deny);
    let unseen = c
        .create_template_session(EMAIL, "lab", "review", 0)
        .expect("issue again");
    lock(&c.inner)
        .reveals
        .get_mut(&unseen)
        .expect("reveal")
        .issued -= Duration::from_secs(300);
    assert!(c.take_reveal(&unseen, EMAIL).is_none());
    let key = c
        .create_machine(EMAIL, "review", "lab".into(), vec!["up".into()], 2, 1)
        .expect("machine");
    let machine = c
        .machine_session(&key, &["up".into()], 1)
        .expect("machine session");
    for token in [machine.as_str(), &f.token] {
        assert!(
            lock(&c.inner)
                .sessions
                .find_token(token)
                .expect("session")
                .grants
                .is_empty()
        );
    }
}
