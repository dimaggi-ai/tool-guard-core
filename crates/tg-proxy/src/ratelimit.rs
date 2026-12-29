//! Token buckets and idle eviction shared with the velocity windows.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const IDLE_EVICT: Duration = Duration::from_secs(30 * 60);
const EVICT_AT: usize = 100_000;

pub struct TokenBucket {
    inner: Mutex<BucketInner>,
}

struct BucketInner {
    tokens: f64,
    cap: f64,
    refill_rate: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            inner: Mutex::new(BucketInner {
                tokens: burst,
                cap: burst,
                refill_rate: rps,
                last: Instant::now(),
            }),
        }
    }

    pub fn take(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(g.last).as_secs_f64();
        g.last = now;
        g.tokens += elapsed * g.refill_rate;
        if g.tokens > g.cap {
            g.tokens = g.cap;
        }
        if g.tokens >= 1.0 {
            g.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn last_access(&self) -> Instant {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).last
    }
}

pub struct PerKey<T>(Mutex<HashMap<String, Arc<T>>>);

impl<T> PerKey<T> {
    pub fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    pub fn get(
        &self,
        key: &str,
        create: impl FnOnce() -> T,
        last_access: fn(&T) -> Instant,
    ) -> Arc<T> {
        let key = if key.is_empty() { "_unknown" } else { key };
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = entries.get(key) {
            return Arc::clone(entry);
        }
        if entries.len() >= EVICT_AT {
            if let Some(cutoff) = Instant::now().checked_sub(IDLE_EVICT) {
                entries.retain(|_, value| last_access(value) >= cutoff);
            }
        }
        let value = Arc::new(create());
        entries.insert(key.to_owned(), Arc::clone(&value));
        value
    }

    pub fn stats(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

pub struct RateLimiter {
    pub buckets: PerKey<TokenBucket>,
    rps: f64,
    burst: f64,
}

impl RateLimiter {
    pub fn new(rps: f64, burst: f64) -> Self {
        Self {
            buckets: PerKey::new(),
            rps,
            burst,
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        self.buckets
            .get(
                key,
                || TokenBucket::new(self.rps, self.burst),
                TokenBucket::last_access,
            )
            .take()
    }
}
