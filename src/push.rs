//! Pushes to ntfy. Plain text only (the iOS app shows Markdown raw), and
//! never a credential value: the text is the requester's name, the item label
//! and the reason.

use std::sync::Mutex;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};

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

// TODO: Gotify, Pushover, Apprise, Matrix, email/SMTP, and a generic webhook.
// ntfy is the only notifier behind this trait today.
pub trait Notifier: Send + Sync {
    /// Queue a push. Never blocks and never fails the caller.
    fn send(&self, push: Push);
}

pub struct Ntfy {
    client: reqwest::Client,
    url: String,
    auth: HeaderValue,
}

impl Ntfy {
    pub fn new(url: &str, token: &str) -> Result<Self, String> {
        let value = zeroize::Zeroizing::new(format!("Bearer {token}"));
        let mut auth = HeaderValue::from_str(&value)
            .map_err(|_| "ntfy token is not a valid header value".to_string())?;
        auth.set_sensitive(true);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .build()
            .map_err(|_| "cannot build the HTTP client".to_string())?;
        Ok(Self {
            client,
            url: url.to_owned(),
            auth,
        })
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

impl Notifier for Ntfy {
    fn send(&self, push: Push) {
        let req = self
            .client
            .post(&self.url)
            .headers(self.headers(&push))
            .body(push.body);
        tokio::spawn(async move {
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => eprintln!("push failed: ntfy answered {}", resp.status().as_u16()),
                Err(e) if e.is_timeout() => eprintln!("push failed: timed out"),
                Err(e) if e.is_connect() => eprintln!("push failed: cannot connect"),
                Err(_) => eprintln!("push failed"),
            }
        });
    }
}

/// Keeps pushes in memory, for tests.
#[derive(Default)]
pub struct Recorder(Mutex<Vec<Push>>);

impl Recorder {
    pub fn take(&self) -> Vec<Push> {
        self.0
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default()
    }
}

impl Notifier for Recorder {
    fn send(&self, push: Push) {
        if let Ok(mut v) = self.0.lock() {
            v.push(push);
        }
    }
}

#[cfg(test)]
mod tests {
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
}
