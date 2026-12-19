package main

import (
	"container/list"
	"sync"
	"time"
)

// tokenBucket implements a simple token-bucket rate limiter, one
// instance per identity. Refills lazily on read.
type tokenBucket struct {
	mu         sync.Mutex
	tokens     float64
	cap        float64
	refillRate float64 // tokens per second
	last       time.Time
}

func newTokenBucket(rps, burst float64) *tokenBucket {
	return newTokenBucketAt(rps, burst, time.Now())
}

func newTokenBucketAt(rps, burst float64, now time.Time) *tokenBucket {
	return &tokenBucket{
		tokens:     burst,
		cap:        burst,
		refillRate: rps,
		last:       now,
	}
}

// take consumes one token if available; returns true on success,
// false when the bucket is empty (rate-limited).
func (b *tokenBucket) take() bool {
	return b.takeAt(time.Now())
}

func (b *tokenBucket) takeAt(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	b.last = now
	b.tokens += elapsed * b.refillRate
	if b.tokens > b.cap {
		b.tokens = b.cap
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

type rateLimitEntry struct {
	key    string
	bucket *tokenBucket
	last   time.Time // guarded by rateLimiter.mu
}

// rateLimiter is the proxy-level keyed token-bucket store.
// Buckets are tracked in a doubly-linked LRU list so idle eviction at maxKeys
// is O(1) without global O(N) scans. Memory is strictly bounded at maxKeys:
// if all maxKeys buckets are still active within idleEvict, new keys are
// denied (HTTP 429) rather than evicting active rate-limited buckets or
// growing the map past maxKeys.
type rateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*list.Element
	order     *list.List // front = most recently used, back = least recently used
	rps       float64
	burst     float64
	idleEvict time.Duration // buckets untouched for this long are eligible for O(1) eviction
	maxKeys   int           // strict cap on distinct buckets in memory
}

// defaultIdleEvict is how long a per-key bucket stays alive without
// activity before being eligible for eviction.
const defaultIdleEvict = 30 * time.Minute

// defaultRateLimitMaxKeys caps the number of distinct rate-limit
// buckets in memory. At 100k entries × ~64 bytes each ≈ 6 MB.
const defaultRateLimitMaxKeys = 100_000

func newRateLimiter(rps, burst float64) *rateLimiter {
	return &rateLimiter{
		buckets:   make(map[string]*list.Element),
		order:     list.New(),
		rps:       rps,
		burst:     burst,
		idleEvict: defaultIdleEvict,
		maxKeys:   defaultRateLimitMaxKeys,
	}
}

// allow returns true if a request keyed by `key` is permitted under
// the bucket. A bucket is created on first use; idle buckets are
// evicted in O(1) from the LRU tail once the map reaches maxKeys.
// If maxKeys is full of active (non-idle) buckets, new keys are denied
// (return false) so an attacker flooding unique keys cannot OOM the proxy
// or evict rate-limited buckets.
//
// An empty key (the rate-limit-key-by field is missing or empty on
// the envelope — misconfigured client or hostile bypass attempt) is
// NOT exempted: all such requests share a single "_unknown" bucket
// so an attacker cannot dodge rate-limiting just by sending an
// envelope with no agent_id.
func (r *rateLimiter) allow(key string) bool {
	if r == nil {
		return true
	}
	if key == "" {
		key = "_unknown"
	}
	now := time.Now()
	r.mu.Lock()
	if r.buckets == nil {
		r.buckets = make(map[string]*list.Element)
	}
	if r.order == nil {
		r.order = list.New()
	}
	if el, ok := r.buckets[key]; ok {
		entry := el.Value.(*rateLimitEntry)
		entry.last = now
		r.order.MoveToFront(el)
		b := entry.bucket
		r.mu.Unlock()
		return b.takeAt(now)
	}
	capLimit := r.maxKeys
	if capLimit <= 0 {
		r.mu.Unlock()
		return false
	}
	cutoff := now.Add(-r.idleEvict)
	for len(r.buckets) >= capLimit {
		back := r.order.Back()
		if back == nil {
			break
		}
		oldest := back.Value.(*rateLimitEntry)
		if !oldest.last.Before(cutoff) {
			// All maxKeys buckets are still active within idleEvict.
			// Fail closed (429) without evicting active buckets or exceeding cap.
			r.mu.Unlock()
			return false
		}
		r.order.Remove(back)
		delete(r.buckets, oldest.key)
	}
	b := newTokenBucketAt(r.rps, r.burst, now)
	el := r.order.PushFront(&rateLimitEntry{
		key:    key,
		bucket: b,
		last:   now,
	})
	r.buckets[key] = el
	r.mu.Unlock()
	return b.takeAt(now)
}

// stats returns the number of distinct keys currently tracked. Exposed via
// /metrics.
func (r *rateLimiter) stats() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buckets)
}
