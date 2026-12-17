//! Prometheus-style metrics primitives for the gateway hot path (PRD F11 §16, M6).
//!
//! Kept dependency-free (std atomics only) so the gateway can emit counters and a
//! decision-latency histogram without pulling in a metrics framework. The rendered
//! text is appended to the existing `/metrics` snapshot by `state::Metrics`.

use std::sync::atomic::{AtomicU64, Ordering};

/// Default upper bounds (ms) for the decision-latency histogram.
pub const DEFAULT_LATENCY_BUCKETS_MS: &[f64] =
    &[1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0];

/// Cumulative histogram of observed values (milliseconds).
///
/// Buckets are non-decreasing upper bounds; the final `+Inf` bucket is implicit and
/// always equals the total observation count.
#[derive(Debug)]
pub struct Histogram {
    bounds: Vec<f64>,
    counts: Vec<AtomicU64>,
    sum: AtomicU64,
    count: AtomicU64,
}

impl Histogram {
    pub fn new(bounds: &[f64]) -> Self {
        let mut bounds = bounds.to_vec();
        bounds.retain(|b| b.is_finite());
        bounds.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let counts = bounds.iter().map(|_| AtomicU64::new(0)).collect();
        Self {
            bounds,
            counts,
            sum: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Record one observation in milliseconds.
    pub fn observe_ms(&self, ms: f64) {
        let ms = if ms.is_finite() && ms >= 0.0 { ms } else { 0.0 };
        for (bound, slot) in self.bounds.iter().zip(self.counts.iter()) {
            if ms <= *bound {
                slot.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.sum.fetch_add(ms as u64, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Total number of observations.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Render the histogram in Prometheus text exposition format.
    pub fn render_prometheus(&self, name: &str, help: &str) -> String {
        let mut out = format!("# HELP {name} {help}\n# TYPE {name} histogram\n");
        for (bound, slot) in self.bounds.iter().zip(self.counts.iter()) {
            out.push_str(&format!(
                "{name}_bucket{{le=\"{bound}\"}} {}\n",
                slot.load(Ordering::Relaxed)
            ));
        }
        let total = self.count.load(Ordering::Relaxed);
        out.push_str(&format!("{name}_bucket{{le=\"+Inf\"}} {total}\n"));
        out.push_str(&format!(
            "{name}_sum {}\n",
            self.sum.load(Ordering::Relaxed)
        ));
        out.push_str(&format!("{name}_count {total}\n"));
        out
    }
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new(DEFAULT_LATENCY_BUCKETS_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_and_count_are_cumulative() {
        let h = Histogram::new(&[10.0, 100.0]);
        h.observe_ms(5.0);
        h.observe_ms(50.0);
        h.observe_ms(500.0);
        assert_eq!(h.count(), 3);
        let text = h.render_prometheus("scopegate_decision_latency_ms", "test");
        assert!(text.contains("scopegate_decision_latency_ms_bucket{le=\"10\"} 1"));
        assert!(text.contains("scopegate_decision_latency_ms_bucket{le=\"100\"} 2"));
        assert!(text.contains("scopegate_decision_latency_ms_bucket{le=\"+Inf\"} 3"));
        assert!(text.contains("scopegate_decision_latency_ms_count 3"));
    }
}
