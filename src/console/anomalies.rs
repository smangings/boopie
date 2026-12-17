//! Advisory checks at the last authorization point. This state is neither
//! persisted nor shared with policy rate limits.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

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

impl Console {
    // Run alongside the upstream send, never between the fence and dispatch.
    // Joining the task keeps outstanding reports bounded by the proxy slots.
    pub(super) async fn report_anomalies(self: &Arc<Self>, alerts: Vec<Alert>) {
        if alerts.is_empty() {
            return;
        }
        let console = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || {
            for Alert {
                session,
                vault,
                service,
                reason,
            } in alerts
            {
                let (code, message) = match reason {
                    Reason::NewHost => ("new_host", "First use of a destination".to_owned()),
                    Reason::Volume(limit) => (
                        "volume_spike",
                        format!("More than {limit} calls in 60 seconds"),
                    ),
                    Reason::OffHours => ("off_hours", "Activity during off-hours".to_owned()),
                };
                if let Some(notifier) = &console.notifier {
                    notifier.send(Push {
                        title: "boopie: unusual activity".into(),
                        body: format!(
                            "{message}: session {session}, vault {vault}, service {service}"
                        ),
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
                console.audit("proxy_anomaly", fields);
            }
        })
        .await;
    }
}
