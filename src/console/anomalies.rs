//! Advisory checks at the last authorization point. This state is neither
//! persisted nor shared with policy rate limits.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::config::{Anomalies, Hours, TrustConfig};
use super::sessions::SessionStore;
use super::{Console, Notifier, Priority, Push, lock};

#[cfg(test)]
mod tests;

#[derive(Default)]
struct History {
    hosts: HashSet<String>,
    recent: VecDeque<Instant>,
    last_interval: Option<u64>,
    last_spike: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
enum Reason {
    NewHost,
    VolumeSpike { requests_per_minute: u16 },
    OffHours,
}

// Only public identifiers cross the reporting boundary, never a request,
// session label, raw host or credential.
#[derive(Clone, Serialize)]
pub(super) struct Alert {
    unix: u64,
    session: String,
    vault: String,
    service: String,
    #[serde(flatten)]
    reason: Reason,
}

impl History {
    fn observe(&mut self, settings: Anomalies, host: &str, at: Instant, unix: u64) -> Vec<Reason> {
        let mut reasons = Vec::new();
        if settings.new_host && !self.hosts.contains(host) {
            self.hosts.insert(host.to_owned());
            reasons.push(Reason::NewHost);
        }
        if let Some(limit) = settings.requests_per_minute {
            // The newest limit + 1 timestamps suffice to distinguish a
            // crossing from a sustained spike, even as old calls age out.
            while self
                .recent
                .front()
                .is_some_and(|t| at.duration_since(*t) >= Duration::from_secs(60))
            {
                self.recent.pop_front();
            }
            match self.recent.len().cmp(&usize::from(limit)) {
                std::cmp::Ordering::Equal => {
                    // At a steady pace, one old timestamp can expire before
                    // every new call. Coalesce those crossings for a minute.
                    if self
                        .last_spike
                        .is_none_or(|last| at.duration_since(last) >= Duration::from_secs(60))
                    {
                        self.last_spike = Some(at);
                        reasons.push(Reason::VolumeSpike {
                            requests_per_minute: limit,
                        });
                    }
                }
                std::cmp::Ordering::Greater => {
                    self.recent.pop_front();
                }
                std::cmp::Ordering::Less => {}
            }
            self.recent.push_back(at);
        }
        if let Some(Hours { start, end }) = settings.off_hours_utc {
            // Shift the UTC day to begin at start, so midnight can't split
            // one interval. The day number also distinguishes skipped days.
            let shifted = unix / 3600 + 24 - u64::from(start);
            let duration = (end + 24 - start) % 24;
            let interval = shifted / 24;
            if shifted % 24 < u64::from(duration)
                && self.last_interval.is_none_or(|last| interval > last)
            {
                self.last_interval = Some(interval);
                reasons.push(Reason::OffHours);
            }
        }
        reasons
    }
}

// A session ID is unique and its vault is immutable. The session store
// bounds the number of histories; the current vault bounds the host set.
#[derive(Default)]
pub(super) struct Tracker(HashMap<String, History>);

impl Tracker {
    pub(super) fn observe(
        &mut self,
        config: &TrustConfig,
        session: &str,
        vault: &str,
        service: &str,
        host: &str,
        unix: u64,
    ) -> Vec<Alert> {
        let Some(settings) = config.vault(vault).map(|v| v.anomalies) else {
            return Vec::new();
        };
        if settings == Anomalies::default() {
            return Vec::new();
        }
        self.0
            .entry(session.to_owned())
            .or_default()
            .observe(settings, host, Instant::now(), unix)
            .into_iter()
            .map(|reason| Alert {
                unix,
                session: session.to_owned(),
                vault: vault.to_owned(),
                service: service.to_owned(),
                reason,
            })
            .collect()
    }

    pub(super) fn remove(&mut self, id: &str) {
        self.0.remove(id);
    }

    pub(super) fn prune(&mut self, sessions: &SessionStore, now: u64) {
        self.0
            .retain(|id, _| sessions.get(id).is_some_and(|s| s.is_open(now)));
    }

    pub(super) fn reload(&mut self, sessions: &SessionStore, old: &TrustConfig, new: &TrustConfig) {
        self.0.retain(|id, history| {
            let Some(session) = sessions.get(id) else {
                return false;
            };
            let (Some(before), Some(after)) =
                (old.vault(&session.vault), new.vault(&session.vault))
            else {
                return false;
            };
            if after.anomalies == Anomalies::default() {
                return false;
            }
            history.hosts.retain(|host| {
                after.anomalies.new_host && after.services.iter().any(|s| s.host == *host)
            });
            if before.anomalies.requests_per_minute != after.anomalies.requests_per_minute {
                history.recent = VecDeque::new();
                history.last_spike = None;
            }
            if before.anomalies.off_hours_utc != after.anomalies.off_hours_utc {
                history.last_interval = None;
            }
            true
        });
    }
}

// At most three detections per batch. The console owns the only sender;
// neither the worker nor queued batches keep the console alive.
pub(super) const QUEUE_LEN: usize = 32;

enum Report {
    Batch(Vec<Alert>),
    Spend(Push),
    #[cfg(test)]
    Barrier(tokio::sync::oneshot::Sender<()>),
}

// Twelve validated identifiers/reasons fit inside the writer's 4 KiB
// optional-field budget, even at maximum lengths. Never queue requests.
const SUMMARY_LIMIT: usize = 12;

#[derive(Default, Serialize)]
pub(super) struct Summary {
    detections: Vec<Alert>,
    omitted_detections: u64,
    dropped_push_batches: u64,
}

impl Summary {
    pub(super) fn fields(&self) -> Value {
        json!(self)
    }
}

pub(super) struct Reporter {
    pending: Mutex<Summary>,
    pushes: Option<PushQueue>,
    dropped: Arc<AtomicU64>,
}

impl Reporter {
    fn new(notifier: Option<&Arc<dyn Notifier>>) -> Self {
        let dropped = Arc::new(AtomicU64::new(0));
        let pushes = notifier.map(|n| PushQueue::start(n, Arc::clone(&dropped)));
        Self {
            pending: Mutex::default(),
            pushes,
            dropped,
        }
    }

    fn submit(&self, alerts: Vec<Alert>) {
        let mut pending = lock(&self.pending);
        for alert in &alerts {
            if pending.detections.len() < SUMMARY_LIMIT {
                pending.detections.push(alert.clone());
            } else {
                pending.omitted_detections += 1;
            }
        }
        if let Some(pushes) = &self.pushes
            && pushes.queue.try_send(Report::Batch(alerts)).is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn take_summary(&self) -> Option<Summary> {
        let mut pending = lock(&self.pending);
        pending.dropped_push_batches += self.dropped.swap(0, Ordering::Relaxed);
        if pending.detections.is_empty()
            && pending.omitted_detections == 0
            && pending.dropped_push_batches == 0
        {
            return None;
        }
        Some(std::mem::take(&mut *pending))
    }

    // Merge counts, never overwrite detections that arrived during the write.
    pub(super) fn count_omitted(&self, summary: Summary) {
        let mut pending = lock(&self.pending);
        pending.omitted_detections += summary.omitted_detections + summary.detections.len() as u64;
        pending.dropped_push_batches += summary.dropped_push_batches;
    }
}

struct PushQueue {
    queue: mpsc::Sender<Report>,
    stopped: Arc<AtomicBool>,
    worker: tokio::task::JoinHandle<()>,
}

impl PushQueue {
    fn start(notifier: &Arc<dyn Notifier>, losses: Arc<AtomicU64>) -> Self {
        let (queue, mut incoming) = mpsc::channel(QUEUE_LEN);
        let notifier = Arc::downgrade(notifier);
        let stopped = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&stopped);
        let worker = tokio::spawn(async move {
            while let Some(report) = incoming.recv().await {
                let stopped = Arc::clone(&cancelled);
                let notifier = notifier.clone();
                // Only one blocking callback at a time. No console, state
                // directory or audit handle is reachable from this worker.
                let task = tokio::task::spawn_blocking(move || match report {
                    Report::Batch(alerts) => {
                        if !stopped.load(Ordering::Acquire)
                            && let Some(notifier) = notifier.upgrade()
                            && let Some(first) = alerts.first()
                        {
                            notifier.send(first.push(&alerts));
                        }
                    }
                    Report::Spend(push) => {
                        if !stopped.load(Ordering::Acquire)
                            && let Some(notifier) = notifier.upgrade()
                        {
                            notifier.send(push);
                        }
                    }
                    #[cfg(test)]
                    Report::Barrier(done) => {
                        let _ = done.send(());
                    }
                });
                if task.await.is_err() {
                    losses.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        Self {
            queue,
            stopped,
            worker,
        }
    }
}

impl Drop for PushQueue {
    fn drop(&mut self) {
        // Drop the receiver and its backlog without waiting for an in-flight
        // callback. That callback may finish, but not start the next alert.
        self.stopped.store(true, Ordering::Release);
        self.worker.abort();
    }
}

impl Console {
    pub(super) fn enqueue_spend(&self, push: Push) {
        let reporter = self
            .reporter
            .get_or_init(|| Reporter::new(self.notifier.as_ref()));
        if let Some(pushes) = &reporter.pushes
            && pushes.queue.try_send(Report::Spend(push)).is_err()
        {
            reporter.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn enqueue_anomalies(&self, alerts: Vec<Alert>) {
        if !alerts.is_empty() {
            self.reporter
                .get_or_init(|| Reporter::new(self.notifier.as_ref()))
                .submit(alerts);
        }
    }

    #[cfg(test)]
    pub(super) async fn flush_anomalies(&self) {
        if let Some(pushes) = self.reporter.get().and_then(|r| r.pushes.as_ref()) {
            tokio::time::timeout(Duration::from_secs(5), async {
                let (done, wait) = tokio::sync::oneshot::channel();
                pushes
                    .queue
                    .send(Report::Barrier(done))
                    .await
                    .expect("worker");
                wait.await.expect("barrier");
            })
            .await
            .expect("anomaly reporter stalled");
        }
    }
}

impl Reason {
    fn message(self) -> String {
        match self {
            Reason::NewHost => "First use of a destination".to_owned(),
            Reason::VolumeSpike {
                requests_per_minute,
            } => format!("More than {requests_per_minute} calls in 60 seconds"),
            Reason::OffHours => "Activity during off-hours".to_owned(),
        }
    }
}

impl Alert {
    // Every batch describes a single dispatch. Keep the audit detections
    // separate but spend at most one notifier queue slot on that call.
    fn push(&self, batch: &[Alert]) -> Push {
        let message = batch
            .iter()
            .map(|alert| alert.reason.message())
            .collect::<Vec<_>>()
            .join("; ");
        Push {
            title: "boopie: unusual activity".into(),
            body: format!(
                "{message}: session {}, vault {}, service {}",
                self.session, self.vault, self.service
            ),
            priority: Priority::Default,
            click: None,
        }
    }
}
