//! File-configured destinations. Only the redacted Push is available here.
//! Keep addresses and authentication separate from displayed text. None of
//! the credential-bearing types implements Debug.

use reqwest::{
    Client, RequestBuilder, Url,
    header::{CONTENT_TYPE, HeaderValue},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Deliver, Failure, Priority, Push, checked_https_url, https_client, send_http};

mod email;
mod matrix;
pub(super) use email::Email;
pub(super) use matrix::Matrix;
#[cfg(test)]
mod tests;

fn config<T: DeserializeOwned>(data: &str) -> Result<T, String> {
    // A struct deserializer can also accept a positional array. Only
    // objects with named fields are a supported credential format.
    if !data.trim_start().starts_with('{') {
        return Err("expected a JSON object".into());
    }
    serde_json::from_str(data).map_err(|_| "invalid notifier configuration".into())
}

fn token(value: &str) -> Result<(), String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("expected a nonempty token without whitespace".into());
    }
    Ok(())
}

fn auth(prefix: &str, value: &str) -> Result<HeaderValue, String> {
    token(value)?;
    let mut header = HeaderValue::from_str(&Zeroizing::new(format!("{prefix}{value}")))
        .map_err(|_| "invalid token".to_string())?;
    header.set_sensitive(true);
    Ok(header)
}

/// Plain text even for clients that linkify bare domains, interpret markup
/// or recognize @mentions. Do not let a reason add another Open line.
fn plain(input: &str, limit: usize) -> String {
    let mut out = String::new();
    for c in input.chars() {
        let c = match c {
            '\u{ad}'
            | '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => '�',
            c if c.is_control() || c.is_whitespace() => ' ',
            '.' | '。' | '．' | '｡' => '·',
            ':' => '∶',
            '@' => '＠',
            '<' => '‹',
            '>' => '›',
            '&' => '＆',
            '[' => '［',
            ']' => '］',
            '*' => '∗',
            '`' => '′',
            '~' => '∼',
            c => c,
        };
        if out.len() + c.len_utf8() > limit {
            out.truncate(out.floor_char_boundary(limit - '…'.len_utf8()));
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

struct Notice<'a> {
    title: String,
    body: String,
    high: bool,
    click: Option<&'a str>,
}

impl<'a> Notice<'a> {
    fn new(push: &'a Push) -> Self {
        let title = plain(&push.title, 240);
        let body = if push.click.as_deref() == Some(&push.body) {
            String::new()
        } else {
            plain(&push.body, 1024)
        };
        Self {
            title: if title.trim().is_empty() {
                "Boopie".into()
            } else {
                title
            },
            body,
            high: push.priority == Priority::High,
            click: push.click.as_deref().filter(|s| {
                s.len() <= 2048 && !s.contains(['<', '>', '|']) && checked_https_url(s).is_ok()
            }),
        }
    }

    fn message(&self) -> &str {
        if self.body.trim().is_empty() {
            "Boopie notification"
        } else {
            &self.body
        }
    }

    fn text(&self) -> String {
        let mut text = if self.high {
            "[High] ".to_owned()
        } else {
            String::new()
        };
        text.push_str(&self.title);
        if !self.body.is_empty() {
            text.push('\n');
            text.push_str(&self.body);
        }
        if let Some(link) = self.click {
            text.push_str("\nOpen: ");
            text.push_str(link);
        }
        text
    }
}

struct Endpoint {
    client: Client,
    url: Url,
}

impl Endpoint {
    fn new(url: &str) -> Result<Self, String> {
        Ok(Self {
            url: checked_https_url(url)?,
            client: https_client()?,
        })
    }

    fn post(&self) -> RequestBuilder {
        self.client.post(self.url.clone())
    }
}

async fn send(req: RequestBuilder) -> Result<reqwest::Response, Failure> {
    send_http(req, false).await
}

async fn json_request(req: RequestBuilder, payload: Value) -> Result<(), Failure> {
    let bytes = serde_json::to_vec(&payload).map_err(|_| Failure::Other)?;
    send(req.header(CONTENT_TYPE, "application/json").body(bytes))
        .await
        .map(drop)
}

pub(super) struct Webhook(Endpoint);

impl Webhook {
    pub(super) fn new(data: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            url: String,
        }
        let c: Config = config(data)?;
        Ok(Self(Endpoint::new(&c.url)?))
    }
}

#[async_trait::async_trait]
impl Deliver for Webhook {
    fn name(&self) -> &'static str {
        "webhook"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        let n = Notice::new(push);
        let mut payload =
            json!({"title":n.title, "body":n.body, "priority":if n.high {"high"} else {"default"}});
        if let Some(link) = n.click {
            payload["click"] = json!(link);
        }
        json_request(self.0.post(), payload).await
    }
}

pub(super) struct Gotify {
    endpoint: Endpoint,
    key: HeaderValue,
}

impl Gotify {
    pub(super) fn new(data: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            url: String,
            token: String,
        }
        let c: Config = config(data)?;
        Ok(Self {
            endpoint: Endpoint::new(&c.url)?,
            key: auth("", &c.token)?,
        })
    }
}

#[async_trait::async_trait]
impl Deliver for Gotify {
    fn name(&self) -> &'static str {
        "gotify"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        let n = Notice::new(push);
        let mut payload =
            json!({"title":n.title, "message":n.message(), "priority":if n.high {8} else {5}});
        if let Some(link) = n.click {
            payload["extras"] = json!({"client::notification":{"click":{"url":link}}});
        }
        json_request(
            self.endpoint
                .post()
                .header("X-Gotify-Key", self.key.clone()),
            payload,
        )
        .await
    }
}

pub(super) struct Pushover {
    endpoint: Endpoint,
    token: Zeroizing<String>,
    user: Zeroizing<String>,
}

impl Pushover {
    pub(super) fn new(data: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            url: String,
            token: String,
            user: String,
        }
        let c: Config = config(data)?;
        token(&c.token)?;
        token(&c.user)?;
        Ok(Self {
            endpoint: Endpoint::new(&c.url)?,
            token: Zeroizing::new(c.token),
            user: Zeroizing::new(c.user),
        })
    }
}

#[async_trait::async_trait]
impl Deliver for Pushover {
    fn name(&self) -> &'static str {
        "pushover"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        let n = Notice::new(push);
        let mut fields = vec![
            ("token", self.token.as_str()),
            ("user", self.user.as_str()),
            ("title", &n.title),
            ("message", n.message()),
            ("priority", if n.high { "1" } else { "0" }),
        ];
        if let Some(link) = n.click.filter(|s| s.len() <= 512) {
            fields.push(("url", link));
        }
        send(self.endpoint.post().form(&fields)).await.map(drop)
    }
}

pub(super) struct Signal {
    endpoint: Endpoint,
    auth: HeaderValue,
    number: String,
    recipients: Vec<String>,
}

impl Signal {
    pub(super) fn new(data: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            url: String,
            token: String,
            number: String,
            recipients: Vec<String>,
        }
        let c: Config = config(data)?;
        let phone = |s: &str| {
            s.strip_prefix('+').is_some_and(|digits| {
                (2..=15).contains(&digits.len())
                    && !digits.starts_with('0')
                    && digits.bytes().all(|b| b.is_ascii_digit())
            })
        };
        if !phone(&c.number) || c.recipients.is_empty() || !c.recipients.iter().all(|s| phone(s)) {
            return Err("expected a sender and recipients in international +number format".into());
        }
        Ok(Self {
            endpoint: Endpoint::new(&c.url)?,
            auth: auth("Bearer ", &c.token)?,
            number: c.number,
            recipients: c.recipients,
        })
    }
}

#[async_trait::async_trait]
impl Deliver for Signal {
    fn name(&self) -> &'static str {
        "signal"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        let req = self
            .endpoint
            .post()
            .header("Authorization", self.auth.clone());
        let payload = json!({
            "number": self.number,
            "recipients": self.recipients,
            "message": Notice::new(push).text(),
            "text_mode": "normal",
        });
        json_request(req, payload).await
    }
}
