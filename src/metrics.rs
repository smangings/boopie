//! Process-local Prometheus text exposition. No global registry: counters
//! belong to the instance they describe and no request can register a series.

mod listener;
pub use listener::Endpoint;

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

#[derive(Default)]
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

// Store disjoint bins. Even during concurrent updates the rendered buckets
// are monotone, and +Inf and count always agree.
pub(crate) struct Histogram {
    bounds: &'static [u64], // milliseconds
    bins: Box<[Counter]>,
    micros: AtomicU64,
}

impl Histogram {
    pub fn new(bounds: &'static [u64]) -> Self {
        Self {
            bounds,
            bins: (0..=bounds.len()).map(|_| Counter::default()).collect(),
            micros: AtomicU64::new(0),
        }
    }

    pub fn timer(&self) -> Timer<'_> {
        Timer(self, std::time::Instant::now())
    }

    pub fn observe(&self, duration: Duration) {
        let i = self
            .bounds
            .partition_point(|&ms| Duration::from_millis(ms) < duration);
        self.bins[i].inc();
        self.micros.fetch_add(duration.as_micros() as u64, Relaxed);
    }
}

pub(crate) const IO_MS: &[u64] = &[10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000];

pub(crate) struct Timer<'a>(&'a Histogram, std::time::Instant);

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        self.0.observe(self.1.elapsed());
    }
}

pub(crate) struct Text(String);

impl Text {
    pub fn new(prefix: &'static str, started: u64, refused: u64) -> Self {
        let mut text = Self(String::new());
        text.gauge("process_start_time_seconds", started);
        let _ = writeln!(
            text.0,
            "# TYPE {prefix}_build_info gauge\n{prefix}_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        let _ = writeln!(
            text.0,
            "# TYPE {prefix}_metrics_refused_total counter\n{prefix}_metrics_refused_total {refused}"
        );
        text
    }

    pub fn gauge(&mut self, name: &'static str, value: impl std::fmt::Display) {
        let _ = writeln!(self.0, "# TYPE {name} gauge\n{name} {value}");
    }

    pub fn family(&mut self, name: &'static str, kind: &'static str) {
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    // `pair` is empty or a pre-escaped vault/service prefix ending in a comma.
    // All other labels and values are literals, never runtime strings.
    pub fn samples(
        &mut self,
        name: &'static str,
        pair: &str,
        key: &'static str,
        values: impl IntoIterator<Item = (&'static str, u64)>,
    ) {
        for (label, n) in values {
            let _ = writeln!(self.0, "{name}{{{pair}{key}=\"{label}\"}} {n}");
        }
    }

    pub fn histogram(&mut self, name: &'static str, labels: &str, h: &Histogram) {
        let mut n = 0;
        for (&ms, bin) in h.bounds.iter().zip(&h.bins) {
            n += bin.get();
            let _ = writeln!(
                self.0,
                "{name}_bucket{{{labels}le=\"{}\"}} {n}",
                ms as f64 / 1000.0
            );
        }
        n += h.bins[h.bounds.len()].get();
        let _ = writeln!(self.0, "{name}_bucket{{{labels}le=\"+Inf\"}} {n}");
        let suffix = labels
            .strip_suffix(',')
            .map(|s| format!("{{{s}}}"))
            .unwrap_or_default();
        let _ = writeln!(
            self.0,
            "{name}_sum{suffix} {}\n{name}_count{suffix} {n}",
            h.micros.load(Relaxed) as f64 / 1e6
        );
    }

    pub fn finish(self) -> String {
        self.0
    }
}

#[cfg(test)]
pub(crate) mod tests;
