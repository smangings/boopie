//! The notifier role: pushes that tell the approver something happened, with
//! a link to the page. Never a credential value: the text is the requester's
//! name, the item or service, and the reason.
//!
//! Each implementation delivers one push at a time
//! through [`Deliver`]. [`FanOut`] is the [`Notifier`] the broker and the
//! console hold: it queues each push for every configured implementation, so
//! a slow or failing one never blocks another, or the request path.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};

mod destinations;
mod fanout;
mod settings;
mod slack;
#[cfg(test)]
mod test_server;

pub use fanout::FanOut;
#[cfg(test)]
pub(crate) use fanout::test_lane;
pub use settings::{NotifierSettings, SlackOptions, Vars};
pub use slack::Slack;

/// Longest any implementation waits for one push.
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priority {
    High,
    Default,
}

#[derive(Clone, Debug)]
pub struct Push {
    pub title: String,
    pub body: String,
    pub priority: Priority,
    /// Page to open from the notification (`X-Click` and a `view` action).
    pub click: Option<String>,
}

/// Private queue metadata, never part of the provider payload. A scheduled
/// push must be checked after dequeue and again before every retry.
#[derive(Clone)]
pub struct ScheduledPush {
    push: Push,
    live: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl ScheduledPush {
    pub(crate) fn new(push: Push, live: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            push,
            live: Arc::new(live),
        }
    }

    pub fn current(&self) -> Option<&Push> {
        (self.live)().then_some(&self.push)
    }
}

#[derive(Clone)]
enum QueuedPush {
    Ordinary(Push),
    Scheduled(ScheduledPush),
}

impl From<Push> for QueuedPush {
    fn from(push: Push) -> Self {
        Self::Ordinary(push)
    }
}

impl QueuedPush {
    fn current(&self) -> Option<&Push> {
        match self {
            Self::Ordinary(push) => Some(push),
            Self::Scheduled(prompt) => prompt.current(),
        }
    }
}

pub trait Notifier: Send + Sync {
    /// Queue a push. Never blocks and never fails the caller.
    fn send(&self, push: Push);

    /// Enqueue only. The caller holds the request lock: never call `current`
    /// inline. Notifiers without guarded delivery must drop these prompts.
    fn send_scheduled(&self, _prompt: ScheduledPush) {}
}

/// Why one delivery failed. Shown in logs, so it never holds a URL, a token
/// or a response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Any non-success status but 429. Only recognized codes are logged.
    Status {
        status: u16,
        code: Option<String>,
    },
    /// 429, with the server's `Retry-After` when it sent one.
    RateLimited(Option<Duration>),
    Timeout,
    Connect,
    Other,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status { status, code: None } => write!(f, "answered {status}"),
            Self::Status {
                status,
                code: Some(code),
            } => write!(f, "answered {status} ({code})"),
            Self::RateLimited(_) => f.write_str("answered 429 (rate limited)"),
            Self::Timeout => f.write_str("timed out"),
            Self::Connect => f.write_str("cannot connect"),
            Self::Other => f.write_str("failed"),
        }
    }
}

/// One notifier implementation. [`FanOut`] calls it from a queue worker,
/// never from the request or approval path.
#[async_trait::async_trait]
pub trait Deliver: Send + Sync {
    /// The implementation's name for logs, such as `ntfy`. Never a URL.
    fn name(&self) -> &'static str;
    async fn deliver(&self, push: &Push) -> Result<(), Failure>;
}

/// `https://` with a host and no user info or fragment. Never include the
/// endpoint (which may itself be a credential) in a diagnostic.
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

/// The shared HTTP client: HTTPS only, no redirects, and
/// [`DELIVERY_TIMEOUT`].
fn https_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(DELIVERY_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .build()
        .map_err(|_| "cannot build the HTTP client".to_string())
}

/// Send `req` and turn the outcome into a [`Failure`]. reqwest's own errors
/// name the URL, so none of them is kept.
async fn send_http(
    req: reqwest::RequestBuilder,
    read_code: bool,
) -> Result<reqwest::Response, Failure> {
    let resp = req.send().await.map_err(|e| {
        if e.is_timeout() {
            Failure::Timeout
        } else if e.is_connect() {
            Failure::Connect
        } else {
            Failure::Other
        }
    })?;
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    if status.as_u16() == 429 {
        let after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        return Err(Failure::RateLimited(after));
    }
    let code = if read_code {
        short_body(resp).await.and_then(|body| error_code(&body))
    } else {
        None
    };
    Err(Failure::Status {
        status: status.as_u16(),
        code,
    })
}

/// Preserve the short, allowlisted error codes of the original transports.
async fn post(req: reqwest::RequestBuilder) -> Result<(), Failure> {
    send_http(req, true).await.map(drop)
}

/// The body when it is at most [`MAX_CODE`] bytes of UTF-8. A longer one is
/// not read to the end.
async fn short_body(mut resp: reqwest::Response) -> Option<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len() + chunk.len() > MAX_CODE + 2 {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).ok()
}

/// Longest error code kept from a response body.
const MAX_CODE: usize = 64;

/// Never log arbitrary response text: even a short lowercase string could
/// be a credential echoed by the server.
fn error_code(body: &str) -> Option<String> {
    match body.trim() {
        code @ ("no_service"
        | "no_service_id"
        | "no_team"
        | "invalid_token"
        | "invalid_payload"
        | "action_prohibited"
        | "channel_not_found"
        | "channel_is_archived"
        | "rollup_error") => Some(code.to_owned()),
        _ => None,
    }
}

pub struct Ntfy {
    client: reqwest::Client,
    url: String,
    auth: HeaderValue,
}

impl Ntfy {
    pub fn new(url: &str, token: &str) -> Result<Self, String> {
        Self::with_client(url, token, https_client()?)
    }

    fn with_client(url: &str, token: &str, client: reqwest::Client) -> Result<Self, String> {
        let value = zeroize::Zeroizing::new(format!("Bearer {token}"));
        let mut auth = HeaderValue::from_str(&value)
            .map_err(|_| "ntfy token is not a valid header value".to_string())?;
        auth.set_sensitive(true);
        Ok(Self {
            client,
            url: url.to_owned(),
            auth,
        })
    }

    /// For tests that serve plain HTTP on loopback.
    #[cfg(test)]
    pub(crate) fn for_tests(url: &str, token: &str) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(DELIVERY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        Self::with_client(url, token, client).expect("ntfy")
    }

    fn headers(&self, push: &Push) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, self.auth.clone());
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        if let Ok(v) = HeaderValue::from_str(&ascii(&push.title)) {
            h.insert("X-Title", v);
        }
        h.insert(
            "X-Priority",
            HeaderValue::from_static(match push.priority {
                Priority::High => "high",
                Priority::Default => "default",
            }),
        );
        if let Some(url) = &push.click {
            if let Ok(v) = HeaderValue::from_str(url) {
                h.insert("X-Click", v);
            }
            if let Ok(v) = HeaderValue::from_str(&format!("view, Open, {url}")) {
                h.insert("X-Actions", v);
            }
        }
        h
    }
}

/// Header-safe title: non-ASCII and control characters become `?`.
fn ascii(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

#[async_trait::async_trait]
impl Deliver for Ntfy {
    fn name(&self) -> &'static str {
        "ntfy"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        let req = self
            .client
            .post(&self.url)
            .headers(self.headers(push))
            .body(push.body.clone());
        post(req).await
    }
}

/// Keeps pushes in memory, for tests.
#[derive(Default)]
pub struct Recorder(Mutex<Vec<QueuedPush>>);

impl Recorder {
    pub fn take(&self) -> Vec<Push> {
        let items = self
            .0
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();
        items
            .iter()
            .filter_map(QueuedPush::current)
            .cloned()
            .collect()
    }
}

impl Notifier for Recorder {
    fn send(&self, push: Push) {
        if let Ok(mut v) = self.0.lock() {
            v.push(push.into());
        }
    }

    fn send_scheduled(&self, prompt: ScheduledPush) {
        if let Ok(mut v) = self.0.lock() {
            v.push(QueuedPush::Scheduled(prompt));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::Server;
    use super::*;

    #[test]
    fn headers_carry_click_action_and_priority_but_print_no_token() {
        let ntfy = Ntfy::new("https://ntfy.example.com/approvals", "tk_test").expect("builds");
        let h = ntfy.headers(&Push {
            title: "Approve mac? é".into(),
            body: "body".into(),
            priority: Priority::High,
            click: Some("https://aac.example/r/abc".into()),
        });
        assert_eq!(h["X-Priority"], "high");
        assert_eq!(h["X-Click"], "https://aac.example/r/abc");
        assert_eq!(h["X-Actions"], "view, Open, https://aac.example/r/abc");
        assert_eq!(h["X-Title"], "Approve mac? ?");
        assert!(h[AUTHORIZATION].is_sensitive());
        assert!(!format!("{h:?}").contains("tk_test"));
    }

    #[test]
    fn rejects_token_that_is_not_a_header_value() {
        assert!(Ntfy::new("https://ntfy.example/t", "bad\ntoken").is_err());
    }

    #[test]
    fn only_a_bare_error_code_is_kept_from_a_body() {
        assert_eq!(error_code("no_service\n").as_deref(), Some("no_service"));
        assert_eq!(error_code(""), None);
        assert_eq!(error_code("https://example.com/x"), None);
        assert_eq!(error_code("Invalid token"), None);
        assert_eq!(error_code("echoed_credential"), None);
        assert_eq!(error_code(&"a".repeat(65)), None);
    }

    #[test]
    fn failures_read_without_urls() {
        let shown = [
            Failure::Status {
                status: 404,
                code: Some("no_service".into()),
            },
            Failure::Status {
                status: 500,
                code: None,
            },
            Failure::RateLimited(Some(Duration::from_secs(3))),
            Failure::Timeout,
            Failure::Connect,
            Failure::Other,
        ]
        .map(|f| f.to_string());
        assert_eq!(
            shown,
            [
                "answered 404 (no_service)",
                "answered 500",
                "answered 429 (rate limited)",
                "timed out",
                "cannot connect",
                "failed",
            ]
        );
    }

    #[tokio::test]
    async fn ntfy_posts_plain_text_with_its_headers() {
        let server = Server::start(200).await;
        let ntfy = Ntfy::for_tests(&server.url("/approvals"), "tk_test");
        ntfy.deliver(&Push {
            title: "Approve mac?".into(),
            body: "mac requests example item.".into(),
            priority: Priority::High,
            click: Some("https://aac.example.com/r/abc".into()),
        })
        .await
        .expect("delivered");
        let seen = server.requests();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].head.starts_with("POST /approvals "));
        let head = seen[0].head.to_ascii_lowercase();
        assert!(head.contains("authorization: bearer tk_test"));
        assert!(head.contains("x-priority: high"));
        assert_eq!(seen[0].body, "mac requests example item.");
    }
}
