package main

import (
	"container/list"
	"sync"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Velocity tracking closes the amount-fragmentation bypass class
// documented in docs/battle-test-results.md: an agent that splits one
// large monetary action into many small ones, each under a per-call cap.
//
// The envelope schema already carries context.verified.agent_velocity.*
// (monetary sum/count over 1h and 24h), and the engine already flattens
// those into fields a normal `gt` rule can read. This tracker keeps a per-key
// sliding window of monetary actions, and when -velocity-track is enabled the
// proxy authoritatively computes and overwrites the monetary fields of
// context.verified.agent_velocity before evaluation (preventing callers from
// spoofing zeroed velocity).
//
// A policy then closes the bypass with an ordinary rule, e.g.:
//
//	field: context.verified.agent_velocity.monetary_sum_1h
//	operator: gt
//	value: 5000            # deny once the 1h refund total would cross $5k

// velocityEvent is one recorded monetary action, or several merged ones.
type velocityEvent struct {
	at     time.Time // of the latest action
	amount float64
	count  int
}

// velocityMaxEventsPerKey bounds a single hot key between 24h prunes so
// a runaway agent cannot grow one window without limit. A window that exceeds
// it merges the events of each velocitySlot; it never forgets an amount. 24h
// has 8,640 slots, so merging always gets the window well below the limit.
const velocityMaxEventsPerKey = 20_000

const velocitySlot = 10 * time.Second

// defaultVelocityIdleEvict matches the 24h velocity window so an active key's
// spend history is not eligible for idle eviction while it still contributes
// to the 24h aggregate.
const defaultVelocityIdleEvict = 24 * time.Hour

// velocitySharedFor is how long a key that leaves the overflow window still
// counts the amounts in it: the 24h window, plus an hour for calls that were
// still running in the overflow window.
const velocitySharedFor = 25 * time.Hour

// velocityWindow holds recent monetary events for one key.
// opMu serializes aggregate -> evaluate -> record for the key so concurrent
// requests cannot race past a cap; mu guards events and last.
type velocityWindow struct {
	opMu   sync.Mutex
	mu     sync.Mutex
	events []velocityEvent
	last   time.Time

	// shared is the overflow window if the key may have amounts in it. They
	// count until sharedUntil. Both fields never change after creation.
	shared      *velocityWindow
	sharedUntil time.Time
	settled     bool // no call of this key runs in shared; guarded by opMu
}

// pruneLocked drops events older than 24h and enforces the hard cap by merging
// the events of each slot into the latest one. A merged amount leaves a window
// when its latest action does, so a sum can be too high for less than one
// slot and is never too low. Caller holds w.mu.
func (w *velocityWindow) pruneLocked(now time.Time) {
	cutoff := now.Add(-24 * time.Hour)
	i := 0
	for i < len(w.events) && w.events[i].at.Before(cutoff) {
		i++
	}
	if i > 0 {
		w.events = append(w.events[:0], w.events[i:]...)
	}
	if len(w.events) > velocityMaxEventsPerKey {
		merged := w.events[:1]
		for _, e := range w.events[1:] {
			last := &merged[len(merged)-1]
			if e.at.Truncate(velocitySlot).Equal(last.at.Truncate(velocitySlot)) {
				*last = velocityEvent{at: e.at, amount: last.amount + e.amount, count: last.count + e.count}
			} else {
				merged = append(merged, e)
			}
		}
		w.events = merged
	}
}

// aggregate returns sum/count over the trailing 1h and 24h of PAST
// events (not including any prospective call).
func (w *velocityWindow) aggregate(now time.Time) (sum1h float64, count1h int, sum24h float64, count24h int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = now
	w.pruneLocked(now)
	cut1h := now.Add(-time.Hour)
	for _, e := range w.events {
		sum24h += e.amount
		count24h += e.count
		if !e.at.Before(cut1h) {
			sum1h += e.amount
			count1h += e.count
		}
	}
	if w.shared != nil && now.Before(w.sharedUntil) {
		s1, c1, s24, c24 := w.shared.aggregate(now)
		sum1h, count1h, sum24h, count24h = sum1h+s1, count1h+c1, sum24h+s24, count24h+c24
	}
	return sum1h, count1h, sum24h, count24h
}

// record appends a monetary action (only executed/allowed or approved calls
// should be recorded so denied attempts don't inflate the window).
func (w *velocityWindow) record(now time.Time, amount float64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, velocityEvent{at: now, amount: amount, count: 1})
	w.last = now
	w.pruneLocked(now)
}

type velocityEntry struct {
	key    string
	window *velocityWindow
	last   time.Time // guarded by velocityTracker.mu
}

// velocityTracker is the proxy-level keyed window store. Windows are tracked
// in an O(1) LRU list so expired windows are evicted in O(1) when at maxKeys.
// If maxKeys is full of active (non-expired) windows, new keys share a single
// overflow window rather than evicting active spend history or growing memory
// past maxKeys. A key that later gets its own window still counts the overflow
// amounts until they are older than 24h: its own earlier amounts are among them.
type velocityTracker struct {
	mu           sync.Mutex
	windows      map[string]*list.Element
	order        *list.List // front = most recently used, back = least recently used
	overflow     *velocityWindow
	overflowUsed time.Time // when windowFor last returned overflow
	idleEvict    time.Duration
	maxKeys      int
}

func newVelocityTracker() *velocityTracker {
	return &velocityTracker{
		windows:   make(map[string]*list.Element),
		order:     list.New(),
		overflow:  &velocityWindow{last: time.Now()},
		idleEvict: defaultVelocityIdleEvict,
		maxKeys:   defaultRateLimitMaxKeys,
	}
}

// windowFor returns (creating if needed) the window for a key. An empty
// key shares a single "_unknown" bucket so a client cannot dodge
// velocity accounting by omitting the key field — same defence the rate
// limiter uses. When maxKeys is full of active (non-expired) keys, new keys
// fall back to a shared fail-closed overflow window without erasing any
// active key's spend history or exceeding maxKeys.
func (v *velocityTracker) windowFor(key string) *velocityWindow {
	if v == nil {
		return nil
	}
	if key == "" {
		key = "_unknown"
	}
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.windows == nil {
		v.windows = make(map[string]*list.Element)
	}
	if v.order == nil {
		v.order = list.New()
	}
	if v.overflow == nil {
		v.overflow = &velocityWindow{last: now}
	}
	if el, ok := v.windows[key]; ok {
		entry := el.Value.(*velocityEntry)
		entry.last = now
		v.order.MoveToFront(el)
		return entry.window
	}
	capLimit := v.maxKeys
	if capLimit <= 0 {
		return v.overflow
	}
	cutoff := now.Add(-v.idleEvict)
	for len(v.windows) >= capLimit {
		back := v.order.Back()
		if back == nil {
			break
		}
		oldest := back.Value.(*velocityEntry)
		if !oldest.last.Before(cutoff) {
			// All maxKeys windows are still active within idleEvict.
			// Route overflow keys to the shared overflow bucket so active
			// spend history is never erased and memory stays strictly capped.
			v.overflowUsed = now
			return v.overflow
		}
		v.order.Remove(back)
		delete(v.windows, oldest.key)
	}
	w := &velocityWindow{last: now}
	if until := v.overflowUsed.Add(velocitySharedFor); now.Before(until) {
		w.shared, w.sharedUntil = v.overflow, until
	}
	el := v.order.PushFront(&velocityEntry{
		key:    key,
		window: w,
		last:   now,
	})
	v.windows[key] = el
	return w
}

// lock returns the window of a key with its opMu held, and the function that
// releases it. No other call of the key runs until then, also when the key
// gets its own window at the same time: a call that waited for the overflow
// window looks up its window again, and the first call in the new window waits
// for the call that holds the overflow window. The last lookup comes after all
// waits: the tracker may drop the key 24h after it, and the caller records its
// amount at this time or later.
func (v *velocityTracker) lock(key string) (w *velocityWindow, unlock func()) {
	for {
		w = v.windowFor(key)
		w.opMu.Lock()
		if w.shared != nil && !w.settled {
			w.shared.opMu.Lock()
			w.settled = true
			w.shared.opMu.Unlock()
		}
		if v.windowFor(key) == w {
			return w, w.opMu.Unlock
		}
		w.opMu.Unlock()
	}
}

// stats returns the number of distinct keys tracked. Exposed via /metrics.
func (v *velocityTracker) stats() int {
	if v == nil {
		return 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.windows)
}

// velocityKey selects the tracking key from the envelope per the
// configured -velocity-key-by field.
func velocityKey(env *domain.ActionEnvelope, keyBy string) string {
	switch keyBy {
	case "session_id":
		return env.SessionID
	case "org_id":
		return env.OrgID
	default:
		return env.AgentID
	}
}
