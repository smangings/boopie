use super::{Broker, Instant, RENAMED, lock, unix_now};
use crate::metrics::{Counter, Histogram, Text};

const REASONS: [&str; 9] = [
    "search",
    "unknown_item",
    "no_reason",
    "replay",
    "deny_listed",
    "renamed",
    "busy",
    "identity_credential",
    "other",
];

fn reason(why: &str) -> &'static str {
    match why {
        "only --id requests are served" => "search",
        "unknown item" => "unknown_item",
        "no reason given" => "no_reason",
        "request ID seen in the last 24 h"
        | "malformed request ID"
        | "replay set full"
        | "could not persist the replay set" => "replay",
        "deny-listed fingerprint" | "deny-listed PSK name" => "deny_listed",
        RENAMED => "renamed",
        "too many requests waiting" => "busy",
        "an identity credential cannot request the broker item" => "identity_credential",
        _ => "other",
    }
}

pub(super) struct Metrics {
    started: u64,
    pub up: Counter,
    pub down: Counter,
    pub sent: Counter,
    pub deny_sent: Counter,
    pub approved: Counter,
    pub denied: Counter,
    pub expired: Counter,
    pub auto: Counter,
    refusals: [Counter; REASONS.len()],
    pub secret_refused: Counter,
    pub wait: Histogram,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started: unix_now(),
            up: Counter::default(),
            down: Counter::default(),
            sent: Counter::default(),
            deny_sent: Counter::default(),
            approved: Counter::default(),
            denied: Counter::default(),
            expired: Counter::default(),
            auto: Counter::default(),
            refusals: Default::default(),
            secret_refused: Counter::default(),
            wait: Histogram::new(&[1000, 5000, 10000, 30000, 60000, 90000, 100000]),
        }
    }

    pub fn refused(&self, why: &str) {
        let slug = reason(why);
        let index = REASONS
            .iter()
            .position(|&s| s == slug)
            .unwrap_or(REASONS.len() - 1);
        self.refusals[index].inc();
    }
}

impl Broker {
    pub fn render_metrics(&self, refused: u64) -> String {
        let m = &self.metrics;
        let mut text = Text::new("aac_broker", m.started, refused);
        text.gauge("aac_broker_relay_up", u8::from(self.relay_up()));
        text.gauge(
            "aac_broker_requests_waiting_limit",
            self.settings.max_waiting,
        );
        {
            let inner = lock(&self.inner);
            let now = Instant::now();
            text.gauge(
                "aac_broker_requests_waiting",
                inner.requests.values().filter(|r| r.is_waiting()).count(),
            );
            text.gauge(
                "aac_broker_windows_open",
                inner.windows.values().filter(|w| w.until > now).count(),
            );
            text.gauge("aac_broker_pairings", inner.pairings.entries().len());
            text.gauge(
                "aac_broker_deny_list_entries",
                inner.deny.entries().len() + inner.deny.psk_names().len(),
            );
        }
        let refusals = REASONS
            .into_iter()
            .zip(m.refusals.iter().map(Counter::get))
            .collect::<Vec<_>>();
        let mut counters = |name, key, values: &[(&'static str, u64)]| {
            text.family(name, "counter");
            text.samples(name, "", key, values.iter().copied());
        };
        counters(
            "aac_broker_relay_transitions_total",
            "state",
            &[("up", m.up.get()), ("down", m.down.get())],
        );
        counters(
            "aac_broker_requests_total",
            "outcome",
            &[
                ("approved", m.approved.get()),
                ("denied", m.denied.get()),
                ("auto_released", m.auto.get()),
                ("expired", m.expired.get()),
                ("refused", refusals.iter().map(|(_, n)| n).sum()),
            ],
        );
        counters("aac_broker_refusals_total", "reason", &refusals);
        counters(
            "aac_broker_releases_total",
            "outcome",
            &[("sent", m.sent.get()), ("deny_sent", m.deny_sent.get())],
        );
        // Never hold the broker lock while inspecting the grant service:
        // its release gate takes the same locks in the opposite order.
        let svc = self.secret_service();
        let empty = crate::secret_grant::SecretMetrics::default();
        let s = svc.as_ref().map_or(&empty, |s| s.metrics.as_ref());
        counters(
            "aac_broker_secret_requests_total",
            "outcome",
            &[
                ("released", s.released.get()),
                ("held", s.held.get()),
                ("approved", s.approved.get()),
                ("denied", s.denied.get()),
                ("expired", s.expired.get()),
                ("refused", s.refused.get() + m.secret_refused.get()),
            ],
        );
        text.gauge(
            "aac_broker_secret_grants_pending",
            svc.map_or(0, |s| s.waiting_count()),
        );
        const WAIT: &str = "aac_broker_approval_wait_seconds";
        text.family(WAIT, "histogram");
        text.histogram(WAIT, "", &m.wait);
        text.finish()
    }
}

#[cfg(test)]
#[test]
fn refusal_literals_have_closed_labels() {
    for line in include_str!("../broker.rs").lines() {
        if let Some(why) = line
            .trim()
            .strip_prefix("why: \"")
            .and_then(|s| s.strip_suffix("\","))
        {
            assert_ne!(reason(why), "other", "{why}");
            assert!(REASONS.contains(&reason(why)));
        }
    }
    assert_eq!(reason("unrecognized text"), "other");
}
