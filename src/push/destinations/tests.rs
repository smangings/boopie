use super::*;
use crate::push::{
    NotifierSettings, Vars,
    test_server::{Seen, Server},
};
use std::time::Duration;

const LINK: &str = "https://example.com/r/abc";

fn prompt() -> Push {
    Push {
        title: "Approve?".into(),
        body: "request <@room> [here](https://example.com/fake)\r\nOpen: fake\u{202e}".into(),
        priority: Priority::High,
        click: Some(LINK.into()),
    }
}

fn notice() -> Push {
    Push {
        title: "Notice".into(),
        body: "done".into(),
        priority: Priority::Default,
        click: None,
    }
}

fn local(server: &Server, path: &str) -> Endpoint {
    Endpoint {
        client: Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .expect("client"),
        url: Url::parse(&server.url(path)).expect("url"),
    }
}

fn json(seen: &Seen) -> Value {
    assert!(
        seen.head
            .to_ascii_lowercase()
            .contains("content-type: application/json")
    );
    assert!(!seen.body.contains("-marker"));
    assert!(!seen.body.contains("@room") && !seen.body.contains("/fake)\r\n"));
    serde_json::from_str(&seen.body).expect("json")
}

#[test]
fn hostile_text_and_invalid_links_are_inert_and_bounded() {
    let mut push = prompt();
    push.title = "🚨".repeat(500);
    push.body.push_str(&"é".repeat(2000));
    let n = Notice::new(&push);
    assert!(n.title.len() <= 240 && n.title.ends_with('…'));
    assert!(n.body.len() <= 1024 && n.body.ends_with('…'));
    assert!(
        !n.body
            .contains(['\n', '\r', '\u{202e}', '@', '<', '>', '[', ']', ':', '.'])
    );
    assert_eq!(n.text().matches("https://").count(), 1);
    assert!(n.text().ends_with(LINK));
    for bad in [
        "https://@example.com",
        "http://example.com",
        "https://example.com/#x",
        "https://example.com/\n",
    ] {
        push.click = Some(bad.into());
        push.body = bad.into();
        let n = Notice::new(&push);
        assert!(n.click.is_none() && n.body.is_empty());
    }
}

#[tokio::test]
async fn configuration_errors_never_echo_credentials_or_unknown_fields() {
    for (name, bad) in [
        (
            "gotify",
            r#"{"url":"https://example.com/message","token":"token-marker\r"}"#,
        ),
        (
            "pushover",
            r#"{"url":"https://example.com","token":"token-marker","user":""}"#,
        ),
        (
            "matrix",
            r#"{"url":"https://example.com","token":"token-marker","room":"alias"}"#,
        ),
        (
            "signal",
            r#"{"url":"https://example.com/v2/send","number":"+123","token":"token-marker","recipients":[]}"#,
        ),
        (
            "email",
            r#"{"host":"example.com","port":465,"username":"id","password":"token-marker","from":"a@example.com","to":"b@example.com\r\nBcc: c@example.com"}"#,
        ),
        ("webhook", r#"{"url":"http://example.com/token-marker"}"#),
        (
            "webhook",
            r#"{"url":"https://example.com","token-marker":true}"#,
        ),
        (
            "webhook",
            r#"{"url":"https://example.com","url":"https://example.com/token-marker"}"#,
        ),
    ] {
        let settings = NotifierSettings::from_lookup(&Vars::BROKER, true, |key| {
            (key == Vars::BROKER.list).then(|| name.into())
        })
        .expect("settings");
        let err = settings
            .build(|file| {
                assert_eq!(file, format!("{name}.json"));
                Ok(Zeroizing::new(bad.into()))
            })
            .err()
            .expect("invalid");
        let shown = format!("{settings:?} {err:?} {err}");
        assert!(!shown.contains("marker") && !shown.contains("example.com"));
    }
}

#[tokio::test]
async fn gotify_uses_a_sensitive_header_and_a_click_action() {
    let server = Server::start(200).await;
    let mut notifier =
        Gotify::new(r#"{"url":"https://example.com/message","token":"gotify-marker"}"#)
            .expect("gotify");
    notifier.endpoint = local(&server, "/message");
    assert!(notifier.key.is_sensitive());
    assert!(!format!("{:?}", notifier.key).contains("marker"));
    notifier.deliver(&prompt()).await.expect("high");
    notifier.deliver(&notice()).await.expect("default");
    let seen = server.requests();
    assert!(seen[0].head.starts_with("POST /message "));
    assert!(
        seen[0]
            .head
            .to_ascii_lowercase()
            .contains("x-gotify-key: gotify-marker")
    );
    let high = json(&seen[0]);
    assert_eq!(high["priority"], 8);
    assert_eq!(high["extras"]["client::notification"]["click"]["url"], LINK);
    assert_eq!(
        json(&seen[1]),
        json!({"priority":5,"title":"Notice","message":"done"})
    );
}

#[tokio::test]
async fn pushover_posts_keys_separately_and_never_uses_emergency_priority() {
    let server = Server::start(200).await;
    let mut notifier = Pushover::new(r#"{"url":"https://example.com/1/messages.json","token":"app-marker","user":"user-marker"}"#).expect("pushover");
    notifier.endpoint = local(&server, "/1/messages.json");
    for p in [prompt(), notice()] {
        notifier.deliver(&p).await.expect("delivery");
    }
    for (i, seen) in server.requests().iter().enumerate() {
        assert!(seen.head.starts_with("POST /1/messages.json ") && !seen.head.contains("marker"));
        let fields: std::collections::HashMap<String, String> =
            serde_urlencoded::from_str(&seen.body).expect("form");
        assert_eq!(fields["token"], "app-marker");
        assert_eq!(fields["user"], "user-marker");
        assert!(!fields["message"].contains("marker") && !fields["title"].contains("marker"));
        assert_eq!(fields["priority"], if i == 0 { "1" } else { "0" });
        assert_eq!(
            fields.get("url").map(String::as_str),
            (i == 0).then_some(LINK)
        );
    }
}

#[tokio::test]
async fn signal_bridge_has_fixed_routing_and_plain_text() {
    let server = Server::start(201).await;
    let mut notifier = Signal::new(r#"{"url":"https://example.com/v2/send","number":"+123","recipients":["+456"],"token":"bridge-marker"}"#).expect("signal");
    notifier.endpoint = local(&server, "/v2/send");
    notifier.deliver(&prompt()).await.expect("deliver");
    notifier.deliver(&notice()).await.expect("deliver");
    let seen = server.requests();
    assert!(seen[0].head.starts_with("POST /v2/send "));
    assert!(
        seen[0]
            .head
            .to_ascii_lowercase()
            .contains("authorization: bearer bridge-marker")
    );
    let high = json(&seen[0]);
    assert_eq!(high["recipients"], json!(["+456"]));
    assert_eq!(high["number"], "+123");
    assert_eq!(high["text_mode"], "normal");
    assert_eq!(high["message"], Notice::new(&prompt()).text());
    assert_eq!(json(&seen[1])["message"], "Notice\ndone");
}

fn matrix(server: &Server) -> Matrix {
    let mut notifier = Matrix::new(
        r#"{"url":"https://example.com","room":"!room/part?x","token":"matrix-marker"}"#,
    )
    .expect("matrix");
    notifier.endpoint = local(server, "/prefix/");
    notifier
}

#[tokio::test]
async fn matrix_checks_state_before_each_plain_send_and_encodes_a_single_room_segment() {
    let server = Server::answering(200, "", r#"[{"type":"m.room.create"}]"#).await;
    let notifier = matrix(&server);
    notifier.deliver(&prompt()).await.expect("send");
    notifier.deliver(&notice()).await.expect("send");
    let seen = server.requests();
    assert_eq!(seen.len(), 4);
    for pair in seen.as_chunks::<2>().0 {
        assert!(
            pair[0]
                .head
                .starts_with("GET /prefix/_matrix/client/v3/rooms/!room%2Fpart%3Fx/state ")
        );
        assert!(pair[1].head.starts_with(
            "PUT /prefix/_matrix/client/v3/rooms/!room%2Fpart%3Fx/send/m.room.message/"
        ));
        for request in pair {
            assert!(
                request
                    .head
                    .to_ascii_lowercase()
                    .contains("authorization: bearer matrix-marker")
            );
        }
    }
    assert_ne!(seen[1].head.lines().next(), seen[3].head.lines().next());
    assert_eq!(
        json(&seen[1]),
        json!({"msgtype":"m.text", "body":Notice::new(&prompt()).text(), "m.mentions":{}})
    );
    assert_eq!(json(&seen[3])["body"], "Notice\ndone");
}

#[tokio::test]
async fn no_matrix_message_if_encrypted_or_unknown() {
    for (status, state) in [
        (
            200,
            r#"[{"type":"m.room.create"},{"type":"m.room.encryption"}]"#,
        ),
        (206, r#"[{"type":"m.room.create"}]"#),
        (200, "[]"),
        (200, "matrix-marker"),
    ] {
        let server = Server::answering(status, "", state).await;
        assert_eq!(
            matrix(&server).deliver(&prompt()).await,
            Err(Failure::Other)
        );
        let seen = server.requests();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].body.is_empty());
    }
}

#[tokio::test]
async fn webhook_is_allowlisted_and_ignores_response_content_and_redirects() {
    let target = Server::start(200).await;
    let hook = Webhook(local(&target, "/hook-marker"));
    hook.deliver(&notice()).await.expect("deliver");
    hook.deliver(&prompt()).await.expect("deliver");
    let seen = target.requests();
    assert_eq!(
        json(&seen[0]),
        json!({"body":"done", "title":"Notice", "priority":"default"})
    );
    assert_eq!(
        json(&seen[1]),
        json!({"body":Notice::new(&prompt()).body,"title":"Approve?","priority":"high","click":LINK})
    );
    let location = format!("Location: {}\r\n", target.url("/unexpected"));
    let server = Server::answering(307, &location, "hook-marker").await;
    let error = Webhook(local(&server, "/hook-marker"))
        .deliver(&prompt())
        .await
        .expect_err("redirect");
    assert_eq!(error.to_string(), "answered 307");
    assert!(!format!("{error:?}").contains("marker"));
    assert_eq!(target.requests().len(), 2);
    let server = Server::answering(429, "Retry-After: 3\r\n", "hook-marker").await;
    let err = Webhook(local(&server, "/hook-marker"))
        .deliver(&notice())
        .await
        .expect_err("limited");
    assert_eq!(err, Failure::RateLimited(Some(Duration::from_secs(3))));
}
