//! Slack incoming webhooks: one implementation of the notifier role.
//!
//! The webhook URL is the credential. It is never logged, pushed or shown:
//! errors describe what is wrong with it without quoting it, and delivery
//! failures name only the status. A message is Block Kit JSON: the title and
//! body as escaped mrkdwn, and a link button to the page. There are no
//! approve or deny buttons, so Slack never needs an endpoint to call back.

use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};

use super::{Deliver, Failure, Priority, Push, SlackOptions, post};

/// Longest title, in characters, after escaping.
const MAX_TITLE: usize = 150;
/// Longest body, in characters, after escaping. With the title and marker
/// it stays under Slack's 3000-character limit for a section.
const MAX_BODY: usize = 2500;
/// Slack's limit for a button URL.
const MAX_LINK: usize = 3000;

/// Marks a high-priority push in the channel.
const HIGH_MARKER: &str = ":rotating_light:";

pub struct Slack {
    client: reqwest::Client,
    webhook: reqwest::Url,
    options: SlackOptions,
}

impl std::fmt::Debug for Slack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slack")
            .field("webhook", &"(hidden)")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl Slack {
    /// `webhook_url` is the incoming webhook's URL, read from its credential
    /// file. Errors never quote it.
    pub fn new(webhook_url: &str, options: SlackOptions) -> Result<Self, String> {
        Ok(Self {
            client: super::https_client()?,
            webhook: check_webhook_url(webhook_url)?,
            options,
        })
    }

    /// For tests that serve plain HTTP on loopback.
    #[cfg(test)]
    pub(crate) fn for_tests(webhook_url: &str, options: SlackOptions) -> Self {
        let client = reqwest::Client::builder()
            .timeout(super::DELIVERY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let webhook = reqwest::Url::parse(webhook_url).expect("url");
        Self {
            client,
            webhook,
            options,
        }
    }
}

/// `https://` with a host and no user info or fragment. The host is not
/// fixed, so a deployment can use any Slack-compatible webhook.
pub(crate) fn check_webhook_url(url: &str) -> Result<reqwest::Url, String> {
    if !url.starts_with("https://") {
        return Err("must start with https://".into());
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| "is not a valid URL".to_string())?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("has no host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not carry a user name or password".into());
    }
    if parsed.fragment().is_some() {
        return Err("must not have a #fragment".into());
    }
    Ok(parsed)
}

/// The Block Kit message for `push`. Every piece of text is escaped, so
/// nothing a requester typed can become a mention, a channel link or a
/// disguised link. Only the `@here` this deployment opted into is markup.
pub(crate) fn message(push: &Push, options: SlackOptions) -> Value {
    let high = push.priority == Priority::High;
    let mut lead = String::new();
    if high && options.here_on_high {
        lead.push_str("<!here> ");
    }
    if high {
        lead.push_str(HIGH_MARKER);
        lead.push(' ');
    }
    let title = escape(&push.title, MAX_TITLE);
    let body = escape(&push.body, MAX_BODY);
    let shown_title = if title.is_empty() {
        String::new()
    } else {
        format!("*{title}*")
    };
    let join = |head: &str| match (head.is_empty(), body.is_empty()) {
        (_, true) => format!("{lead}{head}"),
        (true, false) => format!("{lead}{body}"),
        (false, false) => format!("{lead}{head}\n{body}"),
    };
    let mut blocks = vec![json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": join(&shown_title), "verbatim": true},
    })];
    if let Some(url) = push.click.as_deref().filter(|u| link_ok(u)) {
        blocks.push(json!({
            "type": "actions",
            "elements": [{
                "type": "button",
                "action_id": "open",
                "text": {"type": "plain_text", "text": "Open", "emoji": false},
                "url": url,
            }],
        }));
    }
    json!({
        // Shown in notifications and wherever blocks are not.
        "text": join(&title),
        "blocks": blocks,
        // Slack would otherwise fetch the page to preview it.
        "unfurl_links": false,
        "unfurl_media": false,
    })
}

/// The page link, as boopie builds it: `https://`, no spaces or angle
/// brackets, within Slack's limit.
fn link_ok(url: &str) -> bool {
    url.starts_with("https://")
        && url.len() <= MAX_LINK
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '|'))
}

/// Slack's escaping for `&`, `<` and `>`. Control characters other than a
/// newline become spaces. At most `max` characters: a longer text is cut
/// between escapes and ends with `…`.
fn escape(s: &str, max: usize) -> String {
    let pieces: Vec<std::borrow::Cow<'static, str>> = s
        .chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '\n' => "\n".into(),
            c if c.is_control() => " ".into(),
            c => String::from(c).into(),
        })
        .collect();
    let len = |p: &str| p.chars().count();
    if pieces.iter().map(|p| len(p)).sum::<usize>() <= max {
        return pieces.concat();
    }
    let mut out = String::new();
    let mut used = 0;
    for piece in pieces {
        if used + len(&piece) > max.saturating_sub(1) {
            break;
        }
        used += len(&piece);
        out.push_str(&piece);
    }
    out.push('…');
    out
}

#[async_trait::async_trait]
impl Deliver for Slack {
    fn name(&self) -> &'static str {
        "slack"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        let body = serde_json::to_vec(&message(push, self.options)).map_err(|_| Failure::Other)?;
        let req = self
            .client
            .post(self.webhook.clone())
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body);
        post(req).await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::test_server::Server;
    use super::*;

    const LINK: &str = "https://aac.example.com/r/0123abcd";

    fn push(body: &str, priority: Priority, click: Option<&str>) -> Push {
        Push {
            title: "Approve mac?".into(),
            body: body.into(),
            priority,
            click: click.map(str::to_owned),
        }
    }

    fn section(msg: &Value) -> &str {
        msg["blocks"][0]["text"]["text"].as_str().expect("section")
    }

    fn quiet() -> SlackOptions {
        SlackOptions {
            here_on_high: false,
        }
    }

    #[test]
    fn mentions_and_links_in_requester_text_come_out_inert() {
        let reasons = [
            "deploy <!channel>",
            "see <https://evil.example.com|the docs>",
            "ping <@U0123ABCD> and <#C0123ABCD> and <!subteam^S0123>",
            "a > b & c < d",
        ];
        for reason in reasons {
            let body = format!("mac requests example item.\nReason: {reason}");
            let msg = message(&push(&body, Priority::High, Some(LINK)), quiet());
            let json = serde_json::to_string(&msg).expect("json");
            assert!(!json.contains('<') && !json.contains('>'), "{json}");
            assert_eq!(msg["blocks"][0]["text"]["verbatim"], true);
        }
        let msg = message(
            &push(
                "Reason: <!channel> <https://x|y> &amp;",
                Priority::Default,
                None,
            ),
            quiet(),
        );
        assert_eq!(
            section(&msg),
            "*Approve mac?*\nReason: &lt;!channel&gt; &lt;https://x|y&gt; &amp;amp;"
        );
        assert_eq!(
            msg["text"],
            "Approve mac?\nReason: &lt;!channel&gt; &lt;https://x|y&gt; &amp;amp;"
        );
    }

    #[test]
    fn the_title_is_escaped_too() {
        let mut p = push("body", Priority::Default, None);
        p.title = "Approve <!everyone>?".into();
        let msg = message(&p, quiet());
        assert_eq!(section(&msg), "*Approve &lt;!everyone&gt;?*\nbody");
    }

    #[test]
    fn the_link_is_a_button_and_nothing_else_is() {
        let msg = message(&push("body", Priority::High, Some(LINK)), quiet());
        let blocks = msg["blocks"].as_array().expect("blocks");
        assert_eq!(blocks.len(), 2);
        let button = &blocks[1]["elements"][0];
        assert_eq!(blocks[1]["type"], "actions");
        assert_eq!(button["type"], "button");
        assert_eq!(button["url"], LINK);
        assert_eq!(button["text"]["text"], "Open");
        assert!(!section(&msg).contains(LINK));
        assert_eq!(msg["unfurl_links"], false);
        assert_eq!(msg["unfurl_media"], false);

        let msg = message(&push("body", Priority::High, None), quiet());
        assert_eq!(msg["blocks"].as_array().expect("blocks").len(), 1);
        for odd in ["http://aac.example.com/r/1", "https://a.example/<!here>"] {
            let msg = message(&push("body", Priority::High, Some(odd)), quiet());
            assert_eq!(msg["blocks"].as_array().expect("blocks").len(), 1, "{odd}");
        }
    }

    #[test]
    fn high_priority_is_marked_and_here_is_opt_in() {
        let high = push("body", Priority::High, None);
        let low = push("body", Priority::Default, None);
        assert_eq!(
            section(&message(&high, quiet())),
            ":rotating_light: *Approve mac?*\nbody"
        );
        assert_eq!(section(&message(&low, quiet())), "*Approve mac?*\nbody");
        let loud = SlackOptions { here_on_high: true };
        let msg = message(&high, loud);
        assert_eq!(
            section(&msg),
            "<!here> :rotating_light: *Approve mac?*\nbody"
        );
        assert!(msg["text"].as_str().expect("text").starts_with("<!here> "));
        assert!(!section(&message(&low, loud)).contains("<!here>"));
    }

    #[test]
    fn long_text_is_cut_between_escapes() {
        let body = "<".repeat(5000);
        let msg = message(&push(&body, Priority::High, None), quiet());
        let text = section(&msg);
        assert!(text.chars().count() <= 3000, "{}", text.chars().count());
        let tail = text.rsplit('\n').next().expect("body");
        assert!(tail.ends_with("&lt;…"), "{tail}");
        assert_eq!(escape("abc", 3), "abc");
        assert_eq!(escape("abcd", 3), "ab…");
        assert_eq!(escape("a&b", 7), "a&amp;b");
        assert_eq!(escape("a&bc", 7), "a&amp;…");
        assert_eq!(escape("a&b", 6), "a…");
        assert_eq!(escape("tab\there\r\nok", 50), "tab here \nok");
    }

    #[test]
    fn a_bad_webhook_url_is_refused_without_quoting_it() {
        let secret = "T0000SECRET/B0000SECRET/XXXXSECRET";
        let bad = [
            format!("http://hooks.example.com/services/{secret}"),
            "https://user:XXXXSECRET@hooks.example.com/services/x".to_string(),
            "https://XXXXSECRET@hooks.example.com/services/x".to_string(),
            format!("https://hooks.example.com/services/x#{secret}"),
            format!("https:// hooks.example.com/services/{secret}"),
            "https://".to_string(),
            secret.to_string(),
        ];
        for url in &bad {
            let err = Slack::new(url, quiet()).expect_err(url);
            assert!(!err.contains("SECRET"), "{err}");
            assert!(!err.contains("hooks.example.com"), "{err}");
        }
        let ok = Slack::new(
            &format!("https://hooks.example.com/services/{secret}"),
            quiet(),
        )
        .expect("ok");
        let shown = format!("{ok:?}");
        assert!(
            !shown.contains("SECRET") && !shown.contains("hooks"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn posts_json_to_the_webhook() {
        let server = Server::start(200).await;
        let slack = Slack::for_tests(&server.url("/services/T0/B0/xyz"), quiet());
        slack
            .deliver(&push("body", Priority::High, Some(LINK)))
            .await
            .expect("delivered");
        let seen = server.requests();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].head.starts_with("POST /services/T0/B0/xyz "));
        assert!(
            seen[0]
                .head
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        let sent: Value = serde_json::from_str(&seen[0].body).expect("json");
        assert_eq!(sent["blocks"][1]["elements"][0]["url"], LINK);
    }

    #[tokio::test]
    async fn failures_name_the_status_and_code_only() {
        let server = Server::answering(404, "", "no_service").await;
        let slack = Slack::for_tests(&server.url("/services/T0/B0/SECRET"), quiet());
        let err = slack
            .deliver(&push("body", Priority::High, None))
            .await
            .expect_err("404");
        assert_eq!(
            err,
            Failure::Status {
                status: 404,
                code: Some("no_service".into())
            }
        );

        let long = format!("no_service{}", "_".repeat(100));
        let server = Server::answering(500, "", &long).await;
        let slack = Slack::for_tests(&server.url("/services/T0/B0/SECRET"), quiet());
        let err = slack
            .deliver(&push("body", Priority::High, None))
            .await
            .expect_err("500");
        assert_eq!(
            err,
            Failure::Status {
                status: 500,
                code: None
            }
        );

        let server = Server::answering(429, "retry-after: 7\r\n", "").await;
        let slack = Slack::for_tests(&server.url("/services/T0/B0/SECRET"), quiet());
        let err = slack
            .deliver(&push("body", Priority::High, None))
            .await
            .expect_err("429");
        assert_eq!(err, Failure::RateLimited(Some(Duration::from_secs(7))));

        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let slack = Slack::for_tests(
            &format!("http://127.0.0.1:{port}/services/T0/B0/SECRET"),
            quiet(),
        );
        let err = slack
            .deliver(&push("body", Priority::High, None))
            .await
            .expect_err("closed");
        assert_eq!(err, Failure::Connect);
    }
}
