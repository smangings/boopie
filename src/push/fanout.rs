//! Sends each push to every configured notifier implementation.
//!
//! Each implementation has its own bounded queue and one worker, so a slow,
//! rate-limited or failing one never holds up another, and [`Notifier::send`]
//! never waits. A full queue drops the push with a log line. Each delivery is
//! cut off at [`DELIVERY_TIMEOUT`]. A 429 pauses that worker for the server's
//! `Retry-After` (at most [`MAX_RETRY_WAIT`]), then the push is tried once more.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};

use super::{DELIVERY_TIMEOUT, Deliver, Failure, Notifier, Push};

/// Pushes held for one implementation while it is busy.
pub const QUEUE_LEN: usize = 32;
/// Longest pause after a 429.
pub const MAX_RETRY_WAIT: Duration = Duration::from_secs(30);
/// Pause after a 429 without a usable `Retry-After`.
const DEFAULT_RETRY_WAIT: Duration = Duration::from_secs(1);

type Log = Arc<dyn Fn(&str) + Send + Sync>;

struct Lane {
    name: &'static str,
    queue: mpsc::Sender<Push>,
}

pub struct FanOut {
    lanes: Vec<Lane>,
    log: Log,
}

impl FanOut {
    /// Starts one worker per implementation. Call from inside a Tokio
    /// runtime. Failures go to stderr, by implementation name only.
    pub fn new(notifiers: Vec<Arc<dyn Deliver>>) -> Self {
        Self::with_log(notifiers, Arc::new(|line: &str| eprintln!("{line}")))
    }

    fn with_log(notifiers: Vec<Arc<dyn Deliver>>, log: Log) -> Self {
        let lanes = notifiers
            .into_iter()
            .map(|notifier| {
                let (queue, rx) = mpsc::channel(QUEUE_LEN);
                let name = notifier.name();
                tokio::spawn(work(notifier, rx, Arc::clone(&log)));
                Lane { name, queue }
            })
            .collect();
        Self { lanes, log }
    }

    /// The implementations pushes go to, in order, for the startup line.
    pub fn names(&self) -> Vec<&'static str> {
        self.lanes.iter().map(|lane| lane.name).collect()
    }
}

impl Notifier for FanOut {
    fn send(&self, push: Push) {
        for lane in &self.lanes {
            let why = match lane.queue.try_send(push.clone()) {
                Ok(()) => continue,
                Err(TrySendError::Full(_)) => "queue is full",
                Err(TrySendError::Closed(_)) => "worker stopped",
            };
            (self.log)(&format!("push dropped: {} {why}", lane.name));
        }
    }
}

async fn work(notifier: Arc<dyn Deliver>, mut rx: mpsc::Receiver<Push>, log: Log) {
    let name = notifier.name();
    while let Some(push) = rx.recv().await {
        let mut outcome = attempt(&*notifier, &push).await;
        if let Err(Failure::RateLimited(after)) = &outcome {
            let wait = after.unwrap_or(DEFAULT_RETRY_WAIT).min(MAX_RETRY_WAIT);
            log(&format!(
                "push delayed: {name} is rate limited, retrying in {} s",
                wait.as_secs()
            ));
            tokio::time::sleep(wait).await;
            outcome = attempt(&*notifier, &push).await;
        }
        if let Err(failure) = outcome {
            log(&format!("push failed: {name} {failure}"));
        }
    }
}

async fn attempt(notifier: &dyn Deliver, push: &Push) -> Result<(), Failure> {
    tokio::time::timeout(DELIVERY_TIMEOUT, notifier.deliver(push))
        .await
        .unwrap_or(Err(Failure::Timeout))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::super::test_server::Server;
    use super::super::{Ntfy, Priority, Slack, SlackOptions};
    use super::*;

    fn push(n: usize) -> Push {
        Push {
            title: format!("Approve mac? #{n}"),
            body: "mac requests example item.\nReason: deploy".into(),
            priority: Priority::High,
            click: Some("https://aac.example.com/r/0123abcd".into()),
        }
    }

    #[derive(Default)]
    struct Lines(Mutex<Vec<String>>);

    impl Lines {
        fn log(self: &Arc<Self>) -> Log {
            let me = Arc::clone(self);
            Arc::new(move |line: &str| me.0.lock().expect("lock").push(line.to_owned()))
        }

        fn all(&self) -> Vec<String> {
            self.0.lock().expect("lock").clone()
        }

        /// Waits up to 40 s (paused or real) for a line containing `needle`.
        async fn wait_for(&self, needle: &str) -> Vec<String> {
            let start = tokio::time::Instant::now();
            while start.elapsed() < Duration::from_secs(40) {
                if self.all().iter().any(|l| l.contains(needle)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            self.all()
        }
    }

    /// Answers from a script, then `Ok`. `stuck` never answers.
    #[derive(Default)]
    struct Fake {
        stuck: bool,
        script: Mutex<VecDeque<Result<(), Failure>>>,
        got: Mutex<Vec<String>>,
    }

    impl Fake {
        fn got(&self) -> Vec<String> {
            self.got.lock().expect("lock").clone()
        }
    }

    #[async_trait::async_trait]
    impl Deliver for Fake {
        fn name(&self) -> &'static str {
            if self.stuck { "stuck" } else { "fake" }
        }

        async fn deliver(&self, push: &Push) -> Result<(), Failure> {
            self.got.lock().expect("lock").push(push.title.clone());
            if self.stuck {
                std::future::pending::<()>().await;
            }
            self.script
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or(Ok(()))
        }
    }

    const SECRET_PATH: &str = "/services/T0000SECRET/B0000SECRET/XXXXSECRET";

    fn quiet() -> SlackOptions {
        SlackOptions {
            here_on_high: false,
        }
    }

    fn assert_no_url(lines: &[String], port: u16) {
        for line in lines {
            assert!(!line.contains("SECRET"), "{line}");
            assert!(!line.contains("127.0.0.1"), "{line}");
            assert!(!line.contains(&port.to_string()), "{line}");
            assert!(!line.contains("http"), "{line}");
        }
    }

    #[tokio::test]
    async fn slack_still_gets_the_push_when_ntfy_fails() {
        let ntfy_server = Server::start(500).await;
        let slack_server = Server::start(200).await;
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(
            vec![
                Arc::new(Ntfy::for_tests(&ntfy_server.url("/approvals"), "tk_test")),
                Arc::new(Slack::for_tests(&slack_server.url(SECRET_PATH), quiet())),
            ],
            lines.log(),
        );
        assert_eq!(fan.names(), ["ntfy", "slack"]);
        fan.send(push(1));
        let got = slack_server.wait_for(1).await;
        assert_eq!(got.len(), 1);
        let sent: serde_json::Value = serde_json::from_str(&got[0].body).expect("json");
        assert!(
            sent["text"]
                .as_str()
                .expect("text")
                .contains("Approve mac? #1")
        );
        assert_eq!(ntfy_server.wait_for(1).await.len(), 1);
        let shown = lines.wait_for("push failed").await;
        assert_eq!(shown, ["push failed: ntfy answered 500"]);
    }

    #[tokio::test]
    async fn ntfy_still_gets_the_push_when_slack_fails_and_the_url_is_not_logged() {
        let ntfy_server = Server::start(200).await;
        let slack_server = Server::answering(404, "", "no_service").await;
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(
            vec![
                Arc::new(Slack::for_tests(&slack_server.url(SECRET_PATH), quiet())),
                Arc::new(Ntfy::for_tests(&ntfy_server.url("/approvals"), "tk_test")),
            ],
            lines.log(),
        );
        fan.send(push(1));
        let got = ntfy_server.wait_for(1).await;
        assert_eq!(got.len(), 1);
        assert!(got[0].head.contains("Approve mac? #1"));
        assert_eq!(slack_server.wait_for(1).await.len(), 1);
        let shown = lines.wait_for("push failed").await;
        assert_eq!(shown, ["push failed: slack answered 404 (no_service)"]);
        assert_no_url(&shown, slack_server.port());
    }

    #[tokio::test]
    async fn an_unreachable_slack_is_logged_without_its_url() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let ntfy_server = Server::start(200).await;
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(
            vec![
                Arc::new(Slack::for_tests(
                    &format!("http://127.0.0.1:{port}{SECRET_PATH}"),
                    quiet(),
                )),
                Arc::new(Ntfy::for_tests(&ntfy_server.url("/approvals"), "tk_test")),
            ],
            lines.log(),
        );
        fan.send(push(1));
        assert_eq!(ntfy_server.wait_for(1).await.len(), 1);
        let shown = lines.wait_for("push failed").await;
        assert_eq!(shown, ["push failed: slack cannot connect"]);
        assert_no_url(&shown, port);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stuck_notifier_times_out_without_holding_up_another() {
        let stuck = Arc::new(Fake {
            stuck: true,
            ..Fake::default()
        });
        let fine = Arc::new(Fake::default());
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(
            vec![
                Arc::clone(&stuck) as Arc<dyn Deliver>,
                Arc::clone(&fine) as Arc<dyn Deliver>,
            ],
            lines.log(),
        );
        let started = tokio::time::Instant::now();
        for n in 0..3 {
            fan.send(push(n));
        }
        // send() returned without waiting; the healthy lane drains at once.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(fine.got().len(), 3);
        assert_eq!(started.elapsed(), Duration::ZERO);
        let shown = lines.wait_for("timed out").await;
        assert_eq!(shown[0], "push failed: stuck timed out");
        assert!(started.elapsed() >= DELIVERY_TIMEOUT);
        assert!(!shown.iter().any(|l| l.contains("fake")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_drops_the_push_for_that_notifier_only() {
        let stuck = Arc::new(Fake {
            stuck: true,
            ..Fake::default()
        });
        let fine = Arc::new(Fake::default());
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(
            vec![
                Arc::clone(&stuck) as Arc<dyn Deliver>,
                Arc::clone(&fine) as Arc<dyn Deliver>,
            ],
            lines.log(),
        );
        // The stuck worker holds one push; its queue holds QUEUE_LEN more.
        fan.send(push(0));
        tokio::task::yield_now().await;
        for n in 1..=QUEUE_LEN + 2 {
            fan.send(push(n));
            tokio::task::yield_now().await;
        }
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let dropped: Vec<_> = lines
            .all()
            .into_iter()
            .filter(|l| l.starts_with("push dropped"))
            .collect();
        assert_eq!(dropped, ["push dropped: stuck queue is full"; 2]);
        assert_eq!(fine.got().len(), QUEUE_LEN + 3);
        assert_eq!(stuck.got().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_push_waits_then_is_tried_once_more() {
        let fake = Arc::new(Fake::default());
        fake.script
            .lock()
            .expect("lock")
            .push_back(Err(Failure::RateLimited(Some(Duration::from_secs(5)))));
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(vec![Arc::clone(&fake) as Arc<dyn Deliver>], lines.log());
        let started = tokio::time::Instant::now();
        fan.send(push(1));
        for _ in 0..100 {
            if fake.got().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(fake.got().len(), 2);
        assert!(started.elapsed() >= Duration::from_secs(5));
        assert_eq!(
            lines.all(),
            ["push delayed: fake is rate limited, retrying in 5 s"]
        );

        // A long Retry-After is capped, and a second 429 is a failure.
        let fake = Arc::new(Fake::default());
        for _ in 0..2 {
            fake.script
                .lock()
                .expect("lock")
                .push_back(Err(Failure::RateLimited(Some(Duration::from_secs(3600)))));
        }
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(vec![Arc::clone(&fake) as Arc<dyn Deliver>], lines.log());
        let started = tokio::time::Instant::now();
        fan.send(push(2));
        let shown = lines.wait_for("push failed").await;
        assert_eq!(
            shown,
            [
                "push delayed: fake is rate limited, retrying in 30 s",
                "push failed: fake answered 429 (rate limited)",
            ]
        );
        let waited = started.elapsed();
        assert!(waited >= MAX_RETRY_WAIT && waited < MAX_RETRY_WAIT * 2);
    }
}
