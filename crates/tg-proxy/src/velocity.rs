//! Sliding-window monetary velocity tracker (1h and 24h sum/count per key)
//! using trusted server wall-clock time.

use crate::ratelimit::PerKey;
use std::collections::VecDeque;
use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const VELOCITY_MAX_EVENTS_PER_KEY: usize = 20_000;
const ONE_HOUR_SECS: i64 = 3600;
const TWENTY_FOUR_HOURS_SECS: i64 = 24 * 3600;
const MAX_WAITERS_PER_KEY: usize = 16;
const MAX_WAITERS: usize = 128;
const MAX_WAIT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy)]
struct VelocityEvent {
    at: (i64, u32),
    amount: f64,
}

pub struct VelocityWindow {
    inner: Mutex<WindowInner>,
    queue: Mutex<EvalQueue>,
    ready: Condvar,
}

#[derive(Default)]
struct EvalQueue {
    busy: bool,
    waiting: usize,
}

pub struct VelocityEvalGuard {
    pub window: Arc<VelocityWindow>,
}

impl Drop for VelocityEvalGuard {
    fn drop(&mut self) {
        let mut queue = self.window.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.busy = false;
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
            queue: Mutex::new(EvalQueue::default()),
            ready: Condvar::new(),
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

pub struct VelocityTracker {
    windows: PerKey<VelocityWindow>,
    waiting: AtomicUsize,
}

impl VelocityTracker {
    pub fn new() -> Self {
        Self {
            windows: PerKey::new(),
            waiting: AtomicUsize::new(0),
        }
    }

    pub fn stats(&self) -> usize {
        self.windows.stats()
    }

    pub fn window_for(&self, key: &str) -> Arc<VelocityWindow> {
        self.windows
            .get(key, VelocityWindow::new, VelocityWindow::last_access)
    }

    /// Serialize aggregate through record. Only blocked callers consume queue slots.
    pub fn acquire_eval(&self, key: &str) -> Result<VelocityEvalGuard, &'static str> {
        let window = self.window_for(key);
        let mut queue = window.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.busy {
            if queue.waiting >= MAX_WAITERS_PER_KEY {
                return Err("velocity queue full for this key");
            }
            // This counter only limits capacity. The per-key mutex protects ownership.
            self.waiting
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < MAX_WAITERS).then_some(n + 1)
                })
                .map_err(|_| "velocity queue full for this proxy")?;
            queue.waiting += 1;
            let start = Instant::now();
            let (mut next, timeout) = window
                .ready
                .wait_timeout_while(queue, MAX_WAIT, |q| q.busy)
                .unwrap_or_else(|e| e.into_inner());
            next.waiting -= 1;
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            if timeout.timed_out() || start.elapsed() >= MAX_WAIT {
                // Hand a late wakeup to another waiter if the holder already left.
                if !next.busy {
                    window.ready.notify_one();
                }
                return Err("velocity queue wait timed out");
            }
            queue = next;
        }
        queue.busy = true;
        drop(queue);
        Ok(VelocityEvalGuard { window })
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
        if v.is_sign_negative() {
            "-1.7976931348623157e308".to_string()
        } else {
            "1.7976931348623157e308".to_string()
        }
    } else if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn velocity_limits_count_only_waiters_and_return_slots() {
        let tracker = VelocityTracker::new();
        let holder = tracker.acquire_eval("a").unwrap();
        let window = &holder.window;
        // Seed full queues without creating hundreds of waiting threads.
        window.queue.lock().unwrap().waiting = MAX_WAITERS_PER_KEY;
        tracker
            .waiting
            .store(MAX_WAITERS_PER_KEY, Ordering::Relaxed);
        assert_eq!(
            tracker.acquire_eval("a").err(),
            Some("velocity queue full for this key")
        );
        assert_eq!(tracker.waiting.load(Ordering::Relaxed), MAX_WAITERS_PER_KEY);
        let other = tracker.acquire_eval("b").unwrap();
        tracker.waiting.store(MAX_WAITERS, Ordering::Relaxed);
        assert_eq!(
            tracker.acquire_eval("b").err(),
            Some("velocity queue full for this proxy")
        );
        assert_eq!(other.window.queue.lock().unwrap().waiting, 0);
        assert_eq!(tracker.waiting.load(Ordering::Relaxed), MAX_WAITERS);
        // An idle key needs no queue slot, even when all waiting slots are in use.
        let _independent = tracker.acquire_eval("c").unwrap();
        window.queue.lock().unwrap().waiting -= 1;
        tracker.waiting.fetch_sub(1, Ordering::Relaxed);
        assert_eq!(
            tracker.acquire_eval("a").err(),
            Some("velocity queue wait timed out")
        );
        assert_eq!(
            window.queue.lock().unwrap().waiting,
            MAX_WAITERS_PER_KEY - 1
        );
        assert_eq!(tracker.waiting.load(Ordering::Relaxed), MAX_WAITERS - 1);
    }
}
