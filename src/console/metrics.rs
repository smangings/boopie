use super::{Console, Decision, MAX_PENDING, TrustConfig, lock, unix_now};
use crate::metrics::{Counter, Histogram, IO_MS, Text};

pub(super) const PROXY_LIMIT: usize = 64;
const MAX_PAIRS: usize = 256;
const REQUESTS: &str = "boopie_proxy_requests_total";
const RESPONSES: &str = "boopie_upstream_responses_total";
const UPSTREAM: &str = "boopie_upstream_duration_seconds";
const FETCH: &str = "boopie_credential_fetch_duration_seconds";
const WAIT: &str = "boopie_approval_wait_seconds";
const APPROVALS: &str = "boopie_approvals_total";
const CLASSES: [&str; 5] = ["2xx", "3xx", "4xx", "5xx", "other"];

pub(super) struct ServiceMetrics {
    vault: String,
    service: String,
    labels: String,
    decisions: [Counter; Decision::ALL.len()],
    pub forwarded: Counter,
    responses: [Counter; CLASSES.len()],
    pub duration: Histogram,
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl ServiceMetrics {
    fn new(vault: &str, service: &str) -> Self {
        let labels = if service.is_empty() {
            String::new()
        } else {
            format!(
                "vault=\"{}\",service=\"{}\",",
                escape(vault),
                escape(service)
            )
        };
        Self {
            vault: vault.into(),
            service: service.into(),
            labels,
            decisions: Default::default(),
            forwarded: Counter::default(),
            responses: Default::default(),
            duration: Histogram::new(IO_MS),
        }
    }

    pub fn decision(&self, decision: Decision) {
        self.decisions[decision as usize].inc();
    }

    pub fn response(&self, status: u16) {
        let i = match status / 100 {
            n @ 2..=5 => n as usize - 2,
            _ => 4,
        };
        self.responses[i].inc();
    }
}

pub(super) struct Metrics {
    started: u64,
    services: Vec<ServiceMetrics>,
    other: ServiceMetrics,
    pub unmatched: ServiceMetrics,
    pub requested: Counter,
    pub approved: Counter,
    pub denied: Counter,
    pub timed_out: Counter,
    pub wait: Histogram,
    pub file: Histogram,
    pub store: Histogram,
    /// Getting an OAuth access token: from memory, or minted again.
    pub oauth: Histogram,
    pub mint: Histogram,
}

impl Metrics {
    pub fn new(config: &TrustConfig) -> Self {
        let services = config
            .vaults
            .iter()
            .flat_map(|v| {
                v.services
                    .iter()
                    .map(|s| ServiceMetrics::new(&v.name, &s.name))
            })
            .take(MAX_PAIRS)
            .collect();
        Self {
            started: unix_now(),
            services,
            other: ServiceMetrics::new("_other", "_other"),
            unmatched: ServiceMetrics::new("", ""),
            requested: Counter::default(),
            approved: Counter::default(),
            denied: Counter::default(),
            timed_out: Counter::default(),
            wait: Histogram::new(&[1000, 5000, 10000, 30000, 60000, 90000, 120000, 180000]),
            file: Histogram::new(IO_MS),
            store: Histogram::new(IO_MS),
            oauth: Histogram::new(IO_MS),
            mint: Histogram::new(IO_MS),
        }
    }

    /// One approval settled: how long it waited, and how it ended.
    pub fn settled(&self, deadline: &std::time::Instant, wait: std::time::Duration, outcome: &str) {
        self.wait.observe((*deadline - wait).elapsed());
        match outcome {
            "approved" => self.approved.inc(),
            "denied" => self.denied.inc(),
            _ => self.timed_out.inc(),
        }
    }

    // Only select a pre-existing series. Even a new name after a trust
    // config change cannot add a label until the next start.
    pub fn matched(&self, vault: &str, service: Option<&str>) -> &ServiceMetrics {
        let Some(service) = service else {
            return &self.unmatched;
        };
        self.services
            .iter()
            .find(|s| s.vault == vault && s.service == service)
            .unwrap_or(&self.other)
    }
}

#[cfg(test)]
#[test]
fn only_startup_pairs_get_individual_labels() {
    let services: Vec<_> = (0..=MAX_PAIRS)
        .map(|i| {
            serde_json::json!({
                "name": format!("s{i}"), "host": format!("127.0.0.1:{}", i + 1),
                "scheme": "http", "permission": "always",
                "credential": {"header": "authorization", "value_file": "example"}
            })
        })
        .collect();
    let config = serde_json::json!({"vaults": [{"name": "lab", "services": services}]});
    let metrics = Metrics::new(&TrustConfig::parse(config.to_string().as_bytes()).expect("config"));
    assert_eq!(metrics.services.len(), MAX_PAIRS);
    assert_eq!(metrics.matched("lab", Some("s255")).service, "s255");
    assert_eq!(metrics.matched("lab", Some("s256")).service, "_other");
    assert_eq!(metrics.matched("lab", Some("new")).service, "_other");
    assert!(metrics.matched("lab", None).labels.is_empty());
}

impl Console {
    pub fn render_metrics(&self, refused: u64) -> String {
        let m = &self.metrics;
        let mut text = Text::new("boopie", m.started, refused);
        let (pending, sessions) = {
            let inner = lock(&self.inner);
            let now = unix_now();
            let mut counts = [0u64; 3];
            for session in inner.sessions.list() {
                let index = if session.stopped {
                    2
                } else if session.is_open(now) {
                    0
                } else {
                    1
                };
                counts[index] += 1;
            }
            (inner.pending.len(), counts)
        };
        text.gauge("boopie_approvals_pending", pending);
        text.gauge("boopie_approvals_pending_limit", MAX_PENDING);
        text.gauge("boopie_proxy_up", u8::from(self.proxy_up()));
        text.gauge(
            "boopie_proxy_in_flight",
            PROXY_LIMIT - self.proxy_slots.available_permits(),
        );
        text.gauge("boopie_proxy_in_flight_limit", PROXY_LIMIT);
        text.family("boopie_sessions", "gauge");
        text.samples(
            "boopie_sessions",
            "",
            "state",
            ["open", "expired", "ended"].into_iter().zip(sessions),
        );
        text.family(APPROVALS, "counter");
        text.samples(
            APPROVALS,
            "",
            "outcome",
            [
                ("requested", m.requested.get()),
                ("approved", m.approved.get()),
                ("denied", m.denied.get()),
                ("timed_out", m.timed_out.get()),
            ],
        );
        text.family(WAIT, "histogram");
        text.histogram(WAIT, "", &m.wait);
        text.family(FETCH, "histogram");
        text.histogram(FETCH, "source=\"file\",", &m.file);
        text.histogram(FETCH, "source=\"secret_store\",", &m.store);
        text.histogram(FETCH, "source=\"oauth\",", &m.oauth);
        text.histogram(FETCH, "source=\"mint\",", &m.mint);
        let services = m.services.iter().chain([&m.other]);
        text.family(REQUESTS, "counter");
        for s in services.clone().chain([&m.unmatched]) {
            let decisions = Decision::ALL.map(|d| (d.as_str(), s.decisions[d as usize].get()));
            text.samples(
                REQUESTS,
                &s.labels,
                "outcome",
                decisions
                    .into_iter()
                    .chain([("forwarded", s.forwarded.get())]),
            );
        }
        text.family(RESPONSES, "counter");
        for s in services.clone() {
            text.samples(
                RESPONSES,
                &s.labels,
                "class",
                CLASSES
                    .into_iter()
                    .zip(s.responses.iter().map(Counter::get)),
            );
        }
        text.family(UPSTREAM, "histogram");
        for s in services {
            text.histogram(UPSTREAM, &s.labels, &s.duration);
        }
        text.finish()
    }
}
