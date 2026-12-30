//! Sliding-window monetary velocity tracker (1h and 24h sum/count per key)
//! using trusted server wall-clock time.

use crate::ratelimit::PerKey;
use std::collections::VecDeque;
use std::io::Write as _;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

pub const VELOCITY_MAX_EVENTS_PER_KEY: usize = 20_000;
const ONE_HOUR_SECS: i64 = 3600;
const TWENTY_FOUR_HOURS_SECS: i64 = 24 * 3600;

#[derive(Debug, Clone, Copy)]
struct VelocityEvent {
    at: (i64, u32),
    amount: f64,
}

pub struct VelocityWindow {
    inner: Mutex<WindowInner>,
    busy: Mutex<bool>,
    ready: Condvar,
}

pub struct VelocityEvalGuard {
    window: Arc<VelocityWindow>,
}

impl Drop for VelocityEvalGuard {
    fn drop(&mut self) {
        let mut busy = self.window.busy.lock().unwrap_or_else(|e| e.into_inner());
        *busy = false;
        self.window.ready.notify_one();
    }
}

struct WindowInner {
    events: VecDeque<VelocityEvent>,
    last_access: Instant,
}

impl VelocityWindow {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(WindowInner {
                events: VecDeque::new(),
                last_access: Instant::now(),
            }),
            busy: Mutex::new(false),
            ready: Condvar::new(),
        }
    }

    /// Serializes aggregate -> evaluate -> record for concurrent requests on the same key
    /// without blocking `PerKey` eviction (`last_access`) or other keys.
    pub fn acquire_eval(self: &Arc<Self>) -> VelocityEvalGuard {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        while *busy {
            busy = self.ready.wait(busy).unwrap_or_else(|e| e.into_inner());
        }
        *busy = true;
        VelocityEvalGuard {
            window: Arc::clone(self),
        }
    }

    fn prune_locked(g: &mut WindowInner, now_secs: i64, now_nanos: u32) {
        let cutoff = (now_secs - TWENTY_FOUR_HOURS_SECS, now_nanos);
        while g.events.front().is_some_and(|event| event.at < cutoff) {
            g.events.pop_front();
        }
        while g.events.len() > VELOCITY_MAX_EVENTS_PER_KEY {
            g.events.pop_front();
        }
    }

    pub fn aggregate(&self, now_secs: i64, now_nanos: u32) -> (f64, i64, f64, i64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.last_access = Instant::now();
        Self::prune_locked(&mut g, now_secs, now_nanos);

        let cut1h = (now_secs - ONE_HOUR_SECS, now_nanos);
        let mut sum1h = 0.0;
        let mut count1h = 0i64;
        let mut sum24h = 0.0;
        for e in &g.events {
            sum24h += e.amount;
            if e.at >= cut1h {
                sum1h += e.amount;
                count1h += 1;
            }
        }
        (sum1h, count1h, sum24h, g.events.len() as i64)
    }

    pub fn record(&self, now_secs: i64, now_nanos: u32, amount: f64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.events.push_back(VelocityEvent {
            at: (now_secs, now_nanos),
            amount,
        });
        g.last_access = Instant::now();
        Self::prune_locked(&mut g, now_secs, now_nanos);
    }

    fn last_access(&self) -> Instant {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_access
    }
}

pub type VelocityTracker = PerKey<VelocityWindow>;

impl VelocityTracker {
    pub fn window_for(&self, key: &str) -> Arc<VelocityWindow> {
        self.get(key, VelocityWindow::new, VelocityWindow::last_access)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct VelocityTotals {
    pub sum_1h: f64,
    pub count_1h: i64,
    pub sum_24h: f64,
    pub count_24h: i64,
}

/// Appends the velocity block to an already-validated JSON object without re-encoding
/// the caller's envelope. The engine merges repeated `context`/`verified` objects and
/// replaces `agent_velocity` via the `null` reset followed by the computed block.
pub fn append_velocity_block(raw_object: &[u8], totals: VelocityTotals) -> Vec<u8> {
    let trimmed = raw_object.trim_ascii_end();
    let end = trimmed.len().saturating_sub(1);
    let prefix = &trimmed[..end];
    let is_empty_obj = prefix
        .trim_ascii_end()
        .last()
        .is_none_or(|&last| last == b'{');
    let mut out = Vec::with_capacity(trimmed.len() + 256);
    out.extend_from_slice(prefix);
    if !is_empty_obj {
        out.push(b',');
    }
    let _ = write!(
        out,
        "\"context\":{{\"verified\":{{\"agent_velocity\":null,\"agent_velocity\":{{\"monetary_count_1h\":{},\"monetary_sum_1h\":{},\"monetary_count_24h\":{},\"monetary_sum_24h\":{},\"token_count_1h\":0,\"token_count_24h\":0,\"llm_cost_usd_1h\":0,\"llm_cost_usd_24h\":0}}}}}}}}",
        totals.count_1h,
        format_json_num(totals.sum_1h),
        totals.count_24h,
        format_json_num(totals.sum_24h),
    );
    out
}

fn format_json_num(v: f64) -> String {
    if !v.is_finite() {
        "0".to_string()
    } else if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}
