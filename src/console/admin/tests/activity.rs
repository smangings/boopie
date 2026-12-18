use super::*;
use serde_json::json;
use std::fs;

async fn activity(fix: &Fixture, query: &str) -> String {
    let resp = send(&fix.console, get(&format!("/activity{query}"), Some(EMAIL))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(resp.headers()[header::X_FRAME_OPTIONS], "DENY");
    text(resp).await
}

#[tokio::test]
async fn gated_read_only_and_linked_from_sessions() {
    let fix = sample();
    for email in [None, Some("one,two")] {
        let resp = send(&fix.console, get("/activity", email)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
    let overview = text(send(&fix.console, get("/", Some(EMAIL))).await).await;
    assert!(overview.contains("href=\"/activity\""));
    let (id, token) = fix
        .console
        .create_session_with_token("agent", EMAIL, "agents", &["example-api".into()], 1)
        .expect("session");
    let session =
        text(send(&fix.console, get(&format!("/sessions/{id}"), Some(EMAIL))).await).await;
    assert!(session.contains(&format!("href=\"/activity?session={id}\"")));
    let audit = fix.state.join("audit.log");
    let before = fs::read_to_string(&audit).expect("audit");
    let empty = activity(&fix, "?session=&service=&outcome=&since=&until=").await;
    assert!(empty.contains("No matching decisions"));
    assert!(!empty.contains(EMAIL) && !empty.contains("<script"));
    for query in [
        format!("session={}", token.as_str()),
        format!("service={}", token.as_str()),
        "service=%3Cscript%3E".into(),
        "outcome=secret-input".into(),
        "since=2025-02-29T10:00".into(),
        "until=bad".into(),
        "since=2025-01-02T00:00&until=2025-01-01T00:00".into(),
        "outcome=allowed&outcome=blocked".into(),
        "key=secret-input".into(),
    ] {
        let resp = send(
            &fix.console,
            get(&format!("/activity?{query}"), Some(EMAIL)),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = text(resp).await;
        assert!(body.contains("Invalid activity filters."));
        for secret in [token.as_str(), "secret-input", "script", "file-token"] {
            assert!(!body.contains(secret));
        }
    }
    assert!(
        !activity(&fix, "?service=secret-input")
            .await
            .contains("secret-input")
    );
    assert_eq!(fs::read_to_string(audit).expect("audit"), before);
    assert!(!before.contains(token.as_str()));
}

#[tokio::test]
async fn exact_filters_and_utc_boundaries_precede_the_limit() {
    let fix = sample();
    let id = "a".repeat(32);
    let other = "b".repeat(32);
    // Older records need not refer to a session or service still configured.
    let mut older = String::new();
    for (unix, event, session, service) in [
        (59, "proxy_forward", &id, "old"),
        (60, "proxy_forward", &id, "old"),
        (61, "proxy_forward", &other, "old"),
        (62, "proxy_forward", &id, "older"),
        (63, "approval_request", &id, "old"),
        (64, "proxy_forward", &id, "old"),
        (65, "proxy_forward", &id, "old"),
    ] {
        let _ = writeln!(
            older,
            "{}",
            json!({"unix":unix,"event":event,"vault":"agents","session":session,"service":service})
        );
    }
    fs::write(fix.state.join("audit.log.1"), older).expect("older");
    for i in 0..101 {
        fix.console.audit(
            "proxy_deny",
            json!({"vault":"agents", "service":format!("api-{i}")}),
        );
    }
    let all = activity(&fix, "").await;
    assert!(all.contains("newest 100 matches"));
    assert_eq!(all.matches("<td>Blocked</td>").count(), 100);
    assert!(all.contains(">api-100<") && !all.contains(">api-0<"));
    let page = activity(&fix, &format!("?session={id}&service=old&outcome=allowed&since=1970-01-01T00%3A01&until=1970-01-01T00%3A01%3A05")).await;
    assert!(!page.contains("newest 100 matches"));
    assert_eq!(page.matches("<td>Allowed</td>").count(), 2);
    let newest = page.find("00:01:04Z").expect("newest");
    assert!(newest < page.find("00:01:00Z").expect("inclusive start"));
    assert!(!page.contains(&other) && !page.contains("00:01:05Z"));
    let held = activity(&fix, "?outcome=held").await;
    assert_eq!(held.matches("<tr><td>").count(), 1);
    assert!(held.contains("<td>Held for approval</td>"));
}

#[tokio::test]
async fn missing_fields_never_match_and_untrusted_log_text_stays_off_the_page() {
    let fix = sample();
    let id = "c".repeat(32);
    let opaque = "a9".repeat(32);
    let known = format!("ghp_{}", "z".repeat(36));
    fix.console.audit(
        "proxy_deny",
        json!({"vault":"agents", "host":"example-api", "message":"do-not-show"}),
    );
    fix.console.audit(
        "proxy_rate_limited",
        json!({"vault":"agents", "session":id, "host":"example-api"}),
    );
    fix.console.audit(
        "approval_timeout",
        json!({"vault":"agents", "session":id, "service":"example-api"}),
    );
    for name in ["<script>", &opaque, &known] {
        fix.console.audit(
            "deny",
            json!({"vault":"agents", "session":"bad-id", "service":name, "by":EMAIL, "path":"/do-not-show"}),
        );
    }
    let blocked = activity(&fix, "?outcome=blocked").await;
    assert_eq!(blocked.matches("not recorded").count(), 8);
    assert!(blocked.contains("<td>Blocked (timed out)</td>"));
    for text in ["bad-id", "do-not-show", "script", EMAIL, &opaque, &known] {
        assert!(!blocked.contains(text));
    }
    let limited = activity(&fix, &format!("?outcome=rate_limited&session={id}")).await;
    assert!(limited.contains("<td>Rate limited</td>") && limited.contains("not recorded"));
    let named = activity(&fix, "?service=example-api").await;
    assert_eq!(named.matches("<tr><td>").count(), 1);
    assert!(!named.contains("not recorded"));
}

#[tokio::test]
async fn activity_scopes_rows_and_overflow_before_filtering_by_shared_service_name() {
    let vault = |name: &str, email: &str| {
        json!({
            "name": name, "approvers": [email], "services": [{
                "name": "shared", "host": "api.example.com", "scheme": "https", "permission": "always",
                "credential": {"header": "authorization", "value_file": "up.token"}
            }]
        })
    };
    let other = "b@example.com";
    let fix =
        fixture(&json!({"vaults":[vault("first", EMAIL), vault("second", other)]}).to_string());
    let session = |name: &str, by: &str| {
        fix.console
            .create_session("agent", by, name, &["shared".into()], 1)
            .expect("session")
    };
    let first = session("first", EMAIL);
    let second = session("second", other);
    for id in [&first, &second] {
        // A legacy record can be attributed by its retained session.
        fix.console
            .audit("proxy_forward", json!({"session":id,"service":"shared"}));
    }
    for _ in 0..101 {
        fix.console.audit(
            "proxy_deny",
            json!({"service":"shared","session":"a".repeat(32)}),
        );
    }
    fix.console.audit(
        "proxy_deny",
        json!({"session":first,"vault":"second","service":"shared"}),
    );
    fix.console
        .audit("proxy_deny", json!({"vault":"removed","service":"shared"}));
    for (by, own, foreign) in [(EMAIL, &first, &second), (other, &second, &first)] {
        let page = text(send(&fix.console, get("/activity?service=shared", Some(by))).await).await;
        assert_eq!(page.matches("<tr><td>").count(), 1);
        assert!(page.contains(own) && !page.contains(foreign));
        assert!(!page.contains("newest 100 matches"));
        let filtered = text(
            send(
                &fix.console,
                get(&format!("/activity?session={foreign}"), Some(by)),
            )
            .await,
        )
        .await;
        assert!(filtered.contains("No matching decisions") && !filtered.contains(foreign));
    }
}

#[tokio::test]
async fn damaged_and_unsafe_history_have_fixed_messages() {
    let fix = sample();
    let older = fix.state.join("audit.log.1");
    fs::write(
        &older,
        b"not-json\n{\"event\":\"proxy_forward\",\"unix\":42}",
    )
    .expect("damaged");
    let partial = activity(&fix, "").await;
    assert!(partial.contains("History is incomplete"));
    assert!(!partial.contains("not-json") && !partial.contains("<td>Allowed</td>"));
    fs::remove_file(&older).expect("remove");
    std::os::unix::fs::symlink("sensitive-target", older).expect("link");
    let resp = send(&fix.console, get("/activity", Some(EMAIL))).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = text(resp).await;
    assert!(body.contains("Activity is unavailable"));
    assert!(!body.contains("sensitive-target") && !body.contains("audit.log"));
}
