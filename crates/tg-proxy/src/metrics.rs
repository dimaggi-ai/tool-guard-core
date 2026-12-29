//! Plain-text Prometheus-style metrics for `GET /metrics`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, Ordering};

#[derive(Default)]
pub struct Metrics {
    pub eval_count: AtomicI64,
    pub allow_count: AtomicI64,
    pub deny_count: AtomicI64,
    pub escalate_count: AtomicI64,
    pub flag_count: AtomicI64,
    pub fail_closed_count: AtomicI64,
    pub audit_failure_count: AtomicI64,
    pub load_count: AtomicI64,
}

impl crate::Proxy {
    pub fn render_metrics(&self) -> String {
        let (bytes, appends) = self.audit.stats();
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "tg_proxy_uptime_seconds {}",
            self.started_mono.elapsed().as_secs()
        );
        let _ = writeln!(
            out,
            "tg_proxy_policies_loaded {}",
            self.snapshot.load().policies.len()
        );
        let metrics = &self.metrics;
        for (name, count) in [
            ("policy_reloads", &metrics.load_count),
            ("evaluations", &metrics.eval_count),
            ("evaluations_allowed", &metrics.allow_count),
            ("evaluations_denied", &metrics.deny_count),
            ("evaluations_escalated", &metrics.escalate_count),
            ("evaluations_flagged", &metrics.flag_count),
            ("evaluations_fail_closed", &metrics.fail_closed_count),
            ("audit_append_failures", &metrics.audit_failure_count),
        ] {
            let _ = writeln!(
                out,
                "tg_proxy_{name}_total {}",
                count.load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(out, "tg_proxy_audit_current_bytes {bytes}");
        let _ = writeln!(out, "tg_proxy_audit_appends_total {appends}");
        // Regexes are compiled into the rules file.
        let _ = writeln!(out, "tg_proxy_regex_cache_size 0");
        let buckets = self.rate_limit.as_ref().map_or(0, |r| r.buckets.stats());
        let windows = self.velocity.as_ref().map_or(0, |v| v.stats());
        let _ = writeln!(out, "tg_proxy_rate_limit_keys {buckets}");
        let _ = writeln!(out, "tg_proxy_velocity_keys {windows}");
        out
    }
}
