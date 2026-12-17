//! Slack incoming webhooks: one implementation of the notifier role.
//!
//! The webhook URL is the credential. It is never logged, pushed or shown:
//! errors describe what is wrong with it without quoting it, and delivery
//! failures name only the status. A message is Block Kit JSON: the title and
//! body as escaped plain text, and a link button to the page. There are no
//! approve or deny buttons, so Slack never needs an endpoint to call back.

use reqwest::header::{CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};

use super::{Deliver, Failure, Priority, Push, SlackOptions, post};

/// Longest title, in characters, after escaping.
const MAX_TITLE: usize = 150;
/// Longest body after escaping, below Slack's section limit.
const MAX_BODY: usize = 2500;
/// Slack's limit for a button URL.
const MAX_LINK: usize = 3000;

/// Marks a high-priority push in the channel.
const HIGH_MARKER: &str = "🚨 ";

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
            webhook: checked_https_url(webhook_url)?,
            options,
        })
    }

    /// For tests that serve plain HTTP on loopback.
    #[cfg(test)]
    pub(crate) fn for_tests(webhook_url: &str, options: SlackOptions) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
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
fn checked_https_url(url: &str) -> Result<reqwest::Url, String> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("must start with https://".into());
    };
    // Reject ambiguous authorities before URL normalization can discard them.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty()
        || authority.contains('@')
        || url.contains('\\')
        || !url.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("must have a host and no user info, spaces or backslashes".into());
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
    let marker = if high { HIGH_MARKER } else { "" };
    let title = if push.title.is_empty() {
        "Boopie"
    } else {
        &push.title
    };
    let title = escape(title, MAX_TITLE - marker.chars().count());
    let mut blocks = vec![json!({
        "type": "header",
        "text": {"type": "plain_text", "text": format!("{marker}{title}"), "emoji": false},
    })];
    if high && options.here_on_high {
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": "<!here>", "verbatim": true},
        }));
    }
    // Some pushes use just the approval URL as their ntfy body. In Slack
    // the URL belongs only on the button, never in a text field.
    if !push.body.is_empty() && push.click.as_deref() != Some(push.body.as_str()) {
        blocks.push(json!({
            "type": "section",
            "text": {"type": "plain_text", "text": escape(&push.body, MAX_BODY), "emoji": false},
        }));
    }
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
        // The notification fallback has no plain_text type. Never put requester
        // input there: Slack could interpret markup, names or bare URLs.
        "text": format!("{marker}Boopie notification"),
        "blocks": blocks,
        // Slack would otherwise fetch the page to preview it.
        "unfurl_links": false,
        "unfurl_media": false,
    })
}

/// The page link, as boopie builds it: `https://`, no spaces or angle
/// brackets, within Slack's limit.
fn link_ok(url: &str) -> bool {
    url.len() <= MAX_LINK && !url.contains(['<', '>', '|']) && checked_https_url(url).is_ok()
}

/// Slack's escaping for `&`, `<` and `>`. Control characters other than a
/// newline become spaces. At most `max` characters: a longer text is cut
/// between escapes and ends with `…`.
fn escape(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    let mut chars = s.chars().peekable();
    let mut used = 0;
    while let Some(c) = chars.next() {
        let mut buf = [0; 4];
        let piece = match c {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '\n' => "\n",
            // Make invisible characters and direction overrides visible.
            '\u{00ad}'
            | '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}' => "�",
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => " ",
            c => c.encode_utf8(&mut buf),
        };
        used += piece.chars().count();
        if used > max || (used == max && chars.peek().is_some()) {
            out.push('…');
            break;
        }
        out.push_str(piece);
    }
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
        msg["blocks"][1]["text"]["text"].as_str().expect("section")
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
            "*Approved* _italic_ ~strike~ `code` @here https://example.com",
        ];
        for reason in reasons {
            let body = format!("mac requests example item.\nReason: {reason}");
            let msg = message(&push(&body, Priority::High, Some(LINK)), quiet());
            let json = serde_json::to_string(&msg).expect("json");
            assert!(!json.contains('<') && !json.contains('>'), "{json}");
            assert_eq!(msg["blocks"][0]["type"], "header");
            assert_eq!(msg["blocks"][1]["type"], "section");
            for index in [0, 1] {
                assert_eq!(msg["blocks"][index]["text"]["type"], "plain_text");
                assert_eq!(msg["blocks"][index]["text"]["emoji"], false);
            }
            assert_eq!(section(&msg), escape(&body, MAX_BODY));
            assert_eq!(msg["text"], "🚨 Boopie notification");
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
            "Reason: &lt;!channel&gt; &lt;https://x|y&gt; &amp;amp;"
        );
        assert_eq!(msg["text"], "Boopie notification");
    }

    #[test]
    fn the_title_is_escaped_too() {
        let mut p = push("body", Priority::Default, None);
        p.title = "Approve <!everyone>?".into();
        let msg = message(&p, quiet());
        assert_eq!(
            msg["blocks"][0]["text"]["text"],
            "Approve &lt;!everyone&gt;?"
        );
        p.title = "&".repeat(200);
        p.priority = Priority::High;
        let msg = message(&p, quiet());
        let title = msg["blocks"][0]["text"]["text"].as_str().expect("header");
        assert!(title.chars().count() <= MAX_TITLE);
        assert!(title.ends_with("&amp;…"));
    }

    #[test]
    fn invisible_formatting_is_visible_instead_of_reordering_text() {
        for code in [0xad, 0x61c, 0xfeff]
            .into_iter()
            .chain(0x200b..=0x200f)
            .chain(0x202a..=0x202e)
            .chain(0x2060..=0x2064)
            .chain(0x2066..=0x2069)
        {
            let c = char::from_u32(code).expect("format character");
            assert_eq!(escape(&format!("a{c}b"), 3), "a�b");
        }
    }

    #[test]
    fn randomized_escapes_stay_inert_and_bounded() {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(42);
        let alphabet: Vec<_> = "abc<>&|@!:*_~\u{202e}\u{2066}\u{200b}🦀".chars().collect();
        for _ in 0..10_000 {
            let input: String = (0..rng.gen_range(0..96))
                .map(|_| alphabet[rng.gen_range(0..alphabet.len())])
                .collect();
            let limit = rng.gen_range(1..=MAX_TITLE);
            let text = escape(&input, limit);
            assert!(text.chars().count() <= limit);
            assert!(!text.contains(['<', '>', '\u{202e}', '\u{2066}', '\u{200b}']));
            for suffix in text.split('&').skip(1) {
                assert!(
                    suffix.starts_with("amp;")
                        || suffix.starts_with("lt;")
                        || suffix.starts_with("gt;")
                );
            }
        }
    }

    #[test]
    fn the_link_is_a_button_and_nothing_else_is() {
        let msg = message(&push("body", Priority::High, Some(LINK)), quiet());
        let blocks = msg["blocks"].as_array().expect("blocks");
        assert_eq!(blocks.len(), 3);
        let button = &blocks[2]["elements"][0];
        assert_eq!(blocks[2]["type"], "actions");
        assert_eq!(blocks[2]["elements"].as_array().expect("actions").len(), 1);
        assert_eq!(button["type"], "button");
        assert_eq!(button["url"], LINK);
        assert_eq!(button["text"]["text"], "Open");
        assert!(!section(&msg).contains(LINK));
        assert_eq!(msg["unfurl_links"], false);
        assert_eq!(msg["unfurl_media"], false);

        let msg = message(&push("body", Priority::High, None), quiet());
        assert_eq!(msg["blocks"].as_array().expect("blocks").len(), 2);
        for odd in [
            "http://aac.example.com/r/1",
            "https://a.example/<!here>",
            "https://",
            "https://user@example.com/x",
        ] {
            let msg = message(&push("body", Priority::High, Some(odd)), quiet());
            assert_eq!(msg["blocks"].as_array().expect("blocks").len(), 2, "{odd}");
        }
    }

    #[test]
    fn a_link_only_grant_has_no_inline_url() {
        let msg = message(&push(LINK, Priority::High, Some(LINK)), quiet());
        assert_eq!(msg["blocks"][1]["elements"][0]["url"], LINK);
        assert_eq!(msg.to_string().matches(LINK).count(), 1);
    }

    #[test]
    fn high_priority_is_marked_and_here_is_opt_in() {
        let high = push("<!here> <!channel>", Priority::High, None);
        let low = push("body", Priority::Default, None);
        let msg = message(&high, quiet());
        assert_eq!(msg["blocks"][0]["text"]["text"], "🚨 Approve mac?");
        assert!(!msg.to_string().contains(['<', '>']));
        let loud = SlackOptions { here_on_high: true };
        let msg = message(&high, loud);
        assert_eq!(msg["blocks"][1]["text"]["type"], "mrkdwn");
        assert_eq!(section(&msg), "<!here>");
        assert_eq!(msg["blocks"][2]["text"]["type"], "plain_text");
        assert!(
            !msg.to_string()
                .replacen("<!here>", "", 1)
                .contains(['<', '>'])
        );
        let msg = message(&low, loud);
        assert_eq!(msg["blocks"][0]["text"]["text"], "Approve mac?");
        assert!(!msg.to_string().contains("<!here>"));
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
            format!("https://@hooks.example.com/services/{secret}"),
            format!("https:///hooks.example.com/services/{secret}"),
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
        assert_eq!(sent["blocks"][2]["elements"][0]["url"], LINK);
    }

    #[tokio::test]
    async fn a_redirect_or_echo_cannot_disclose_the_webhook() {
        let target = Server::start(200).await;
        let location = format!("location: {}\r\n", target.url("/redirect"));
        let server = Server::answering(302, &location, "echoed_secret").await;
        let slack = Slack::for_tests(&server.url("/services/echoed_secret"), quiet());
        let err = slack
            .deliver(&push("body", Priority::Default, None))
            .await
            .expect_err("redirect");
        assert_eq!(err.to_string(), "answered 302");
        assert!(target.requests().is_empty());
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
