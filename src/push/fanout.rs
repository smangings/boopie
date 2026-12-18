//! Sends each push to every configured notifier implementation.
//!
//! Each implementation has its own bounded queue and one worker, so a slow,
//! rate-limited or failing one never holds up another, and [`Notifier::send`]
//! never waits for delivery. Prompts go ahead of other pushes. Each delivery is
//! cut off at [`DELIVERY_TIMEOUT`]. A 429 pauses that worker for the server's
//! `Retry-After` (at most [`MAX_RETRY_WAIT`]), then the push is tried once more.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

use super::{
    DELIVERY_TIMEOUT, Deliver, Failure, Notifier, Priority, Push, QueuedPush, ScheduledPush,
};

/// Pushes held for one implementation while it is busy.
pub const QUEUE_LEN: usize = 32;
/// Longest pause after a 429.
pub const MAX_RETRY_WAIT: Duration = Duration::from_secs(30);
/// Pause after a 429 without a usable `Retry-After`.
const DEFAULT_RETRY_WAIT: Duration = Duration::from_secs(1);

type Log = Arc<dyn Fn(&str) + Send + Sync>;

// A pairing notice links to the bare origin, not a pending decision.
// A flood of new fingerprints must not give those notices prompt rank.
fn rank(item: &QueuedPush) -> u8 {
    // Ranking runs under the queue lock. Never consult a request lock here.
    let push = match item {
        QueuedPush::Ordinary(push) => push,
        QueuedPush::Scheduled(prompt) => &prompt.push,
    };
    match push.priority {
        Priority::Default => 0,
        // Linkless alerts (including canaries and emergency pauses) must
        // survive a queue full of agent-triggered approval prompts.
        Priority::High if push.click.is_none() => 3,
        Priority::High => match push.click.as_deref().and_then(|url| url.split_once("://")) {
            Some((_, rest)) if rest.contains('/') => 2,
            _ => 1,
        },
    }
}

#[derive(Default)]
struct Pending {
    pushes: VecDeque<QueuedPush>,
    closed: bool,
}

#[derive(Default)]
struct Queue {
    pending: Mutex<Pending>,
    ready: Notify,
}

impl Queue {
    /// Returns true if either the incoming push or an older one was dropped.
    fn enqueue(&self, push: impl Into<QueuedPush>) -> bool {
        let push = push.into();
        let mut pending = self.pending.lock().expect("push queue");
        let pushes = &mut pending.pushes;
        let full = pushes.len() == QUEUE_LEN;
        if full {
            let incoming = rank(&push);
            let Some(index) = pushes.iter().position(|p| rank(p) < incoming) else {
                return true;
            };
            pushes.remove(index);
        }
        pushes.push_back(push);
        drop(pending);
        self.ready.notify_one();
        full
    }

    async fn next(&self) -> Option<QueuedPush> {
        loop {
            {
                let mut pending = self.pending.lock().expect("push queue");
                // max_by_key takes the last tie: scan backwards for FIFO within a rank.
                let pushes = &mut pending.pushes;
                if let Some((index, _)) =
                    pushes.iter().enumerate().rev().max_by_key(|(_, p)| rank(p))
                {
                    return pushes.remove(index);
                }
                if pending.closed {
                    return None;
                }
            }
            // One consumer: notify_one retains a permit even before this await.
            self.ready.notified().await;
        }
    }
}

struct Lane {
    name: &'static str,
    queue: Arc<Queue>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for Lane {
    fn drop(&mut self) {
        // Drain outstanding pushes, then release the worker and its credentials.
        self.queue.pending.lock().expect("push queue").closed = true;
        self.queue.ready.notify_one();
    }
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

    pub(crate) fn with_log(notifiers: Vec<Arc<dyn Deliver>>, log: Log) -> Self {
        let lanes = notifiers
            .into_iter()
            .map(|notifier| {
                let queue = Arc::new(Queue::default());
                let name = notifier.name();
                let worker = tokio::spawn(work(notifier, Arc::clone(&queue), Arc::clone(&log)));
                Lane {
                    name,
                    queue,
                    worker,
                }
            })
            .collect();
        Self { lanes, log }
    }

    /// The implementations pushes go to, in order, for the startup line.
    pub fn names(&self) -> Vec<&'static str> {
        self.lanes.iter().map(|lane| lane.name).collect()
    }

    fn enqueue(&self, push: QueuedPush) {
        for lane in &self.lanes {
            let why = if lane.worker.is_finished() {
                "worker stopped"
            } else if lane.queue.enqueue(push.clone()) {
                "queue is full"
            } else {
                continue;
            };
            (self.log)(&format!("push dropped: {} {why}", lane.name));
        }
    }
}

impl Notifier for FanOut {
    fn send(&self, push: Push) {
        self.enqueue(push.into());
    }

    fn send_scheduled(&self, prompt: ScheduledPush) {
        self.enqueue(QueuedPush::Scheduled(prompt));
    }
}

async fn work(notifier: Arc<dyn Deliver>, queue: Arc<Queue>, log: Log) {
    let name = notifier.name();
    while let Some(push) = queue.next().await {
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

async fn attempt(notifier: &dyn Deliver, item: &QueuedPush) -> Result<(), Failure> {
    // Both the first attempt and the post-429 attempt pass here, outside
    // the queue lock. Release every request lock before calling the provider.
    let Some(push) = item.current() else {
        return Ok(());
    };
    tokio::time::timeout(DELIVERY_TIMEOUT, notifier.deliver(push))
        .await
        .unwrap_or(Err(Failure::Timeout))
}

#[cfg(test)]
pub(crate) mod test_lane;

#[cfg(test)]
mod tests {
    use super::super::test_server::Server;
    use super::super::{Ntfy, Slack, SlackOptions};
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
            sent["blocks"][0]["text"]["text"]
                .as_str()
                .expect("header")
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

    #[tokio::test]
    async fn failing_webhook_does_not_leak_to_logs_or_another_destination() {
        use crate::push::{NotifierSettings, Vars};
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("address").port();
        drop(closed);
        let settings = NotifierSettings::from_lookup(&Vars::BROKER, true, |key| {
            (key == Vars::BROKER.list).then(|| "webhook".into())
        })
        .expect("settings");
        let mut built = settings
            .build(|_| {
                Ok(zeroize::Zeroizing::new(format!(
                    r#"{{"url":"https://127.0.0.1:{port}/SECRET"}}"#
                )))
            })
            .expect("webhook");
        let server = Server::start(200).await;
        built.push(Arc::new(Ntfy::for_tests(
            &server.url("/approvals"),
            "other-token",
        )));
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(built, lines.log());
        fan.send(push(1));
        let requests = server.wait_for(1).await;
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].head.contains("SECRET") && !requests[0].body.contains("SECRET"));
        let shown = lines.wait_for("push failed: webhook").await;
        assert_eq!(shown.len(), 1);
        assert_no_url(&shown, port);
        assert!(!shown[0].contains("other-token"));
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
    async fn a_prompt_goes_next_after_a_flood_on_a_stuck_worker() {
        let stuck = Arc::new(Fake {
            stuck: true,
            ..Fake::default()
        });
        let lines = Arc::new(Lines::default());
        let fan = FanOut::with_log(vec![stuck.clone()], lines.log());
        fan.send(push(0));
        tokio::task::yield_now().await;
        assert_eq!(stuck.got(), [push(0).title]);
        for n in 1..=100 {
            fan.send(Push {
                priority: Priority::Default,
                ..push(n)
            });
        }
        fan.send(push(101));
        assert_eq!(
            lines.all(),
            vec!["push dropped: stuck queue is full"; 101 - QUEUE_LEN]
        );
        tokio::time::advance(DELIVERY_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert_eq!(stuck.got(), [push(0).title, push(101).title]);
    }

    #[tokio::test]
    async fn linkless_security_alert_survives_a_full_prompt_queue() {
        let queue = Queue::default();
        for n in 0..QUEUE_LEN {
            assert!(!queue.enqueue(push(n)));
        }
        assert!(queue.enqueue(Push {
            click: None,
            ..push(99)
        }));
        assert!(queue.enqueue(push(100)));
        assert_eq!(
            queue
                .next()
                .await
                .expect("queued")
                .current()
                .expect("live")
                .title,
            push(99).title
        );
    }

    #[tokio::test]
    async fn eviction_uses_age_and_delivery_preserves_fifo_within_rank() {
        let queue = Queue::default();
        let alert = |n| Push {
            click: Some("https://example.com".into()),
            ..push(n)
        };
        assert!(!queue.enqueue(alert(0)));
        assert!(!queue.enqueue(Push {
            priority: Priority::Default,
            ..push(1)
        }));
        for n in 2..QUEUE_LEN {
            assert!(!queue.enqueue(Push {
                click: Some("https://example.com".into()),
                ..push(n)
            }));
        }
        // The oldest lower rank is the alert, even though a default is queued too.
        assert!(queue.enqueue(push(100)));
        assert!(queue.enqueue(alert(101)));
        assert!(queue.enqueue(alert(102))); // cannot replace an equal rank
        // Close before draining so a lost entry fails the test instead of waiting.
        queue.pending.lock().expect("queue").closed = true;
        let next = async || {
            queue
                .next()
                .await
                .expect("queued")
                .current()
                .expect("live")
                .title
                .clone()
        };
        assert_eq!(next().await, push(100).title);
        for n in 2..QUEUE_LEN {
            assert_eq!(next().await, push(n).title);
        }
        assert_eq!(next().await, push(101).title);
        assert!(queue.next().await.is_none());
    }

    #[tokio::test]
    async fn dropping_the_last_sender_drains_and_releases_the_notifier() {
        let fake = Arc::new(Fake::default());
        let fan = FanOut::new(vec![fake.clone()]);
        fan.send(push(1));
        drop(fan);
        tokio::task::yield_now().await;
        assert_eq!(fake.got(), [push(1).title]);
        assert_eq!(Arc::strong_count(&fake), 1);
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
