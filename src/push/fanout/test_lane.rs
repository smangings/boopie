//! Deterministically stop a real FanOut lane before its first attempt or
//! between attempts. A low-priority fence proves that the worker drained.
use super::*;
use tokio::time::{advance, timeout};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Stop {
    Blocked,
    Backoff,
}

#[derive(Default)]
struct Probe {
    blocked: Notify,
    resume: Notify,
    backoff: Notify,
    drained: Notify,
    attempts: Mutex<Vec<Push>>,
    log: Mutex<Vec<String>>,
    rate_limit: bool,
}

const RETRY: Duration = Duration::from_secs(2);

#[async_trait::async_trait]
impl Deliver for Probe {
    fn name(&self) -> &'static str {
        "probe"
    }

    async fn deliver(&self, push: &Push) -> Result<(), Failure> {
        match push.title.as_str() {
            "block" => {
                self.blocked.notify_one();
                self.resume.notified().await;
            }
            "fence" => self.drained.notify_one(),
            _ => {
                let mut attempts = self.attempts.lock().expect("attempts");
                attempts.push(push.clone());
                if self.rate_limit && attempts.len() == 1 {
                    return Err(Failure::RateLimited(Some(RETRY)));
                }
            }
        }
        Ok(())
    }
}

pub(crate) struct TestLane {
    pub notifier: Arc<FanOut>,
    probe: Arc<Probe>,
}

fn marker(title: &str) -> Push {
    Push {
        title: title.into(),
        body: String::new(),
        priority: Priority::Default,
        click: None,
    }
}

impl TestLane {
    pub async fn new(stop: Stop) -> Self {
        let probe = Arc::new(Probe {
            rate_limit: stop == Stop::Backoff,
            ..Default::default()
        });
        let capture = probe.clone();
        let notifier = Arc::new(FanOut::with_log(
            vec![probe.clone()],
            Arc::new(move |line| {
                capture.log.lock().expect("log").push(line.to_owned());
                if line.starts_with("push delayed:") {
                    capture.backoff.notify_one();
                }
            }),
        ));
        if stop == Stop::Blocked {
            notifier.send(marker("block"));
            timeout(RETRY, probe.blocked.notified())
                .await
                .expect("worker blocked");
        }
        Self { notifier, probe }
    }

    pub async fn enqueued(&self) {
        if self.probe.rate_limit {
            timeout(RETRY, self.probe.backoff.notified())
                .await
                .expect("worker saw 429");
        } else {
            let queue = &self.notifier.lanes[0].queue;
            let pending = queue.pending.lock().expect("queue");
            assert_eq!(pending.pushes.len(), 1);
            assert!(matches!(
                pending.pushes.front(),
                Some(QueuedPush::Scheduled(_))
            ));
        }
    }

    pub async fn drain(self, live: bool, private: &[&str]) {
        self.notifier.send(marker("fence"));
        if self.probe.rate_limit {
            advance(RETRY).await;
        } else {
            self.probe.resume.notify_one();
        }
        timeout(RETRY, self.probe.drained.notified())
            .await
            .expect("worker drained");
        let attempts = self.probe.attempts.lock().expect("attempts");
        let log = self.probe.log.lock().expect("log");
        assert_eq!(
            attempts.len(),
            usize::from(self.probe.rate_limit) + usize::from(live)
        );
        assert_eq!(log.len(), usize::from(self.probe.rate_limit));
        let shown = format!("{attempts:?}{log:?}");
        for value in private {
            assert!(!shown.contains(value), "private text reached a notifier");
        }
    }
}
