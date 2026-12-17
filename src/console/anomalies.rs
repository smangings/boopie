//! Advisory checks at the last authorization point. This state is neither
//! persisted nor shared with policy rate limits.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::sync::mpsc;

use crate::audit::AuditFile;

use super::config::{Anomalies, Hours, TrustConfig};
use super::sessions::SessionStore;
use super::{Console, Priority, Push};

#[cfg(test)]
mod tests;

#[derive(Default)]
struct History {
    hosts: HashSet<String>,
    recent: VecDeque<Instant>,
    last_interval: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum Reason {
    NewHost,
    Volume(u16),
    OffHours,
}

// Only public identifiers cross the reporting boundary, never a request,
// session label, raw host or credential.
pub(super) struct Alert {
    session: String,
    vault: String,
    service: String,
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
                std::cmp::Ordering::Equal => reasons.push(Reason::Volume(limit)),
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
    #[cfg(test)]
    Barrier(tokio::sync::oneshot::Sender<()>),
}

pub(super) struct Reporter {
    queue: mpsc::Sender<Report>,
    dropped: Arc<AtomicU64>,
}

impl Reporter {
    fn start(console: &Console) -> Self {
        let (queue, mut incoming) = mpsc::channel(QUEUE_LEN);
        let dropped = Arc::new(AtomicU64::new(0));
        let losses = Arc::clone(&dropped);
        let audit = Arc::downgrade(&console.audit);
        let notifier = console.notifier.as_ref().map(Arc::downgrade);
        tokio::spawn(async move {
            while let Some(report) = incoming.recv().await {
                let Some(audit) = audit.upgrade() else { break };
                let notifier = notifier.as_ref().and_then(Weak::upgrade);
                let counter = Arc::clone(&losses);
                // Only the worker waits for I/O. Finish this batch before
                // taking another, even when the blocking pool is busy.
                let task = tokio::task::spawn_blocking(move || match report {
                    Report::Batch(alerts) => {
                        for alert in alerts {
                            alert.report(&audit, notifier.as_deref());
                        }
                        Self::report_losses(&audit, &counter);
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
        Self { queue, dropped }
    }

    fn submit(&self, alerts: Vec<Alert>) {
        if self.queue.try_send(Report::Batch(alerts)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn report_losses(audit: &AuditFile, dropped: &AtomicU64) {
        let batches = dropped.swap(0, Ordering::Relaxed);
        if batches != 0
            && Console::write_audit(audit, "proxy_anomaly_dropped", json!({"batches": batches}))
                .is_err()
        {
            // Keep the count for the next pass if the audit file is down.
            dropped.fetch_add(batches, Ordering::Relaxed);
        }
    }

    pub(super) fn check_closed(&self, audit: &AuditFile) {
        // A stopped worker can't announce its own losses. Housekeeping can.
        if self.queue.is_closed() {
            Self::report_losses(audit, &self.dropped);
        }
    }
}

impl Console {
    pub(super) fn enqueue_anomalies(&self, alerts: Vec<Alert>) {
        if !alerts.is_empty() {
            self.reporter
                .get_or_init(|| Reporter::start(self))
                .submit(alerts);
        }
    }

    #[cfg(test)]
    pub(super) async fn flush_anomalies(&self) {
        if let Some(reporter) = self.reporter.get() {
            tokio::time::timeout(Duration::from_secs(5), async {
                let (done, wait) = tokio::sync::oneshot::channel();
                reporter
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

impl Alert {
    fn report(self, audit: &AuditFile, notifier: Option<&dyn super::Notifier>) {
        let Alert {
            session,
            vault,
            service,
            reason,
        } = self;
        let (code, message) = match reason {
            Reason::NewHost => ("new_host", "First use of a destination".to_owned()),
            Reason::Volume(limit) => (
                "volume_spike",
                format!("More than {limit} calls in 60 seconds"),
            ),
            Reason::OffHours => ("off_hours", "Activity during off-hours".to_owned()),
        };
        if let Some(notifier) = notifier {
            notifier.send(Push {
                title: "boopie: unusual activity".into(),
                body: format!("{message}: session {session}, vault {vault}, service {service}"),
                priority: Priority::Default,
                click: None,
            });
        }
        let mut fields = json!({
            "session": session, "vault": vault, "service": service, "reason": code,
        });
        if let Reason::Volume(limit) = reason {
            fields["requests_per_minute"] = json!(limit);
        }
        let _ = Console::write_audit(audit, "proxy_anomaly", fields);
    }
}
