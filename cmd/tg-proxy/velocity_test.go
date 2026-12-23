package main

import (
	"math/rand"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func TestVelocityWindow_Aggregate(t *testing.T) {
	w := &velocityWindow{}
	base := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)

	// Two events 90 and 30 minutes ago, one 2 minutes ago.
	w.record(base.Add(-90*time.Minute), 500)
	w.record(base.Add(-30*time.Minute), 700)
	w.record(base.Add(-2*time.Minute), 300)

	s1, c1, s24, c24 := w.aggregate(base)
	if c1 != 2 || s1 != 1000 {
		t.Errorf("1h window: got sum=%v count=%d, want sum=1000 count=2", s1, c1)
	}
	if c24 != 3 || s24 != 1500 {
		t.Errorf("24h window: got sum=%v count=%d, want sum=1500 count=3", s24, c24)
	}
}

func TestVelocityWindow_Prune24h(t *testing.T) {
	w := &velocityWindow{}
	base := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	w.record(base.Add(-26*time.Hour), 999) // outside 24h — should be pruned
	w.record(base.Add(-1*time.Hour), 100)

	_, _, s24, c24 := w.aggregate(base)
	if c24 != 1 || s24 != 100 {
		t.Errorf("expected the 26h-old event pruned: got sum=%v count=%d", s24, c24)
	}
	if len(w.events) != 1 {
		t.Errorf("expected pruned slice len 1, got %d", len(w.events))
	}
}

func TestVelocityWindow_HardCap(t *testing.T) {
	w := &velocityWindow{}
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)
	for i := 0; i < velocityMaxEventsPerKey+500; i++ {
		w.record(now, 1)
	}
	if len(w.events) > velocityMaxEventsPerKey {
		t.Errorf("hard cap breached: %d > %d", len(w.events), velocityMaxEventsPerKey)
	}
	const total = velocityMaxEventsPerKey + 500
	if s1, c1, s24, c24 := w.aggregate(now); s1 != total || c1 != total || s24 != total || c24 != total {
		t.Errorf("over the cap: got 1h %v/%d and 24h %v/%d, want %d everywhere", s1, c1, s24, c24, total)
	}
}

// Many small actions must not push an amount out of the window, and a merged
// amount must still leave it.
func TestVelocityWindow_SumsOverTheCap(t *testing.T) {
	w := &velocityWindow{}
	// Half a slot past the hour, so that the end of the window falls inside a
	// slot: a merged event with the time of its first action would leave early.
	start := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC).Add(velocitySlot / 2)
	const perHour = 4 * velocityMaxEventsPerKey
	at := func(i int) time.Time { return start.Add(time.Duration(i) * time.Hour / perHour) }

	w.record(start, 5000)
	for i := 1; i < perHour; i++ {
		w.record(at(i), 0.5)
	}
	if s1, c1, _, _ := w.aggregate(at(perHour - 1)); s1 != 5000+0.5*(perHour-1) || c1 != perHour {
		t.Errorf("after one hour: got %v in %d actions", s1, c1)
	}

	for i := perHour; i < 30*perHour; i++ {
		w.record(at(i), 0.5)
		if len(w.events) > velocityMaxEventsPerKey {
			t.Fatalf("hard cap breached: %d", len(w.events))
		}
	}
	s1, c1, s24, c24 := w.aggregate(at(30*perHour - 1))
	for _, got := range []struct {
		name  string
		sum   float64
		count int
		hours int
	}{{"1h", s1, c1, 1}, {"24h", s24, c24, 24}} {
		want := got.hours * perHour
		if got.count < want || got.count > want+want/100 || got.sum != 0.5*float64(got.count) {
			t.Errorf("%s window: got %v in %d actions, want %d to %d actions of 0.5", got.name, got.sum, got.count, want, want+want/100)
		}
	}
}

func TestVelocityTracker_KeyingAndBound(t *testing.T) {
	v := newVelocityTracker()
	v.maxKeys = 3
	v.idleEvict = time.Nanosecond // everything is immediately evictable

	// Distinct keys beyond the cap trigger a sweep; because idleEvict is
	// ~0 the old windows are reaped and the map stays bounded.
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		w := v.windowFor(k)
		if w == nil {
			t.Fatalf("nil window for %q", k)
		}
		time.Sleep(time.Millisecond)
	}
	if got := v.stats(); got > 3 {
		t.Errorf("tracker exceeded maxKeys after sweep: %d", got)
	}

	// Empty key collapses to the shared _unknown bucket.
	if v.windowFor("") != v.windowFor("") {
		t.Error("empty key should map to a stable shared window")
	}
}

// expireOldest lets the least recently used key look idle for 25 hours.
func expireOldest(v *velocityTracker) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.order.Back().Value.(*velocityEntry).last = time.Now().Add(-25 * time.Hour)
}

// A key above the limit spends in the overflow window. When a tracked key
// expires, the next key gets its own window. The amounts it spent before must
// still count, and only as long as they are inside the 24h window.
func TestVelocityTracker_KeepsOverflowAmounts(t *testing.T) {
	v := newVelocityTracker()
	v.maxKeys = 2
	v.windowFor("a")
	v.windowFor("b")
	expireOldest(v)
	if w := v.windowFor("c"); w == v.overflow || w.shared != nil {
		t.Fatal("the overflow window was never used, so c needs a plain window of its own")
	}

	now := time.Now()
	v.windowFor("d").record(now, 4000)
	if v.windowFor("d") != v.overflow {
		t.Fatal("d should use the overflow window")
	}
	v.overflowUsed = now.Add(-10 * time.Hour)
	expireOldest(v)
	w := v.windowFor("d")
	if w == v.overflow || v.stats() != 2 {
		t.Fatalf("d should have its own window, with 2 keys tracked, got %d", v.stats())
	}
	if want := now.Add(15 * time.Hour); !w.sharedUntil.Equal(want) {
		t.Errorf("sharedUntil = %v, want 25 hours after the last use, %v", w.sharedUntil, want)
	}
	w.record(now, 5)
	if s1, c1, s24, c24 := w.aggregate(now); s1 != 4005 || c1 != 2 || s24 != 4005 || c24 != 2 {
		t.Errorf("sums after the move = %v (%d), %v (%d), want 4005 (2) for both", s1, c1, s24, c24)
	}
	// The tracker does not know whose amount is in the overflow window, so the
	// next key that gets a window of its own counts it too.
	expireOldest(v)
	if _, _, s24, _ := v.windowFor("e").aggregate(now); s24 != 4000 {
		t.Errorf("24h sum of e = %v, want the 4000 of the overflow window", s24)
	}

	// From sharedUntil on, the amounts in the overflow window no longer count.
	v.overflow.record(w.sharedUntil, 700)
	if _, _, s24, c24 := w.aggregate(w.sharedUntil); s24 != 5 || c24 != 1 {
		t.Errorf("24h sum at sharedUntil = %v (%d), want 5 (1)", s24, c24)
	}
	v.overflowUsed = time.Now().Add(-velocitySharedFor)
	expireOldest(v)
	if v.windowFor("f").shared != nil {
		t.Error("f counts an overflow window that nobody used for 25 hours")
	}
}

// Random calls of eight keys over many days of simulated time, with room for
// one to four keys: no sum may ever be below the true sum of the key.
func TestVelocityTracker_SumsAreNeverTooLow(t *testing.T) {
	type spent struct {
		at     time.Time
		amount float64
	}
	moved := 0
	for seed := range int64(100) {
		synctest.Test(t, func(t *testing.T) {
			r := rand.New(rand.NewSource(seed))
			v := newVelocityTracker()
			v.maxKeys = 1 + r.Intn(4)
			gap := time.Duration(1+r.Intn(600)) * time.Minute
			history := map[string][]spent{}
			for range 400 {
				time.Sleep(time.Duration(r.Int63n(int64(gap))))
				key := strconv.Itoa(min(r.Intn(8), r.Intn(8)))
				w, unlock := v.lock(key)
				if w.shared != nil {
					moved++
				}
				now := time.Now()
				var want1, want24 float64
				for _, e := range history[key] {
					if !e.at.Before(now.Add(-24 * time.Hour)) {
						want24 += e.amount
					}
					if !e.at.Before(now.Add(-time.Hour)) {
						want1 += e.amount
					}
				}
				if s1, _, s24, _ := w.aggregate(now); s1 < want1 || s24 < want24 {
					t.Fatalf("seed %d, key %s: sums %v and %v, want at least %v and %v", seed, key, s1, s24, want1, want24)
				}
				amount := float64(1 + r.Intn(100))
				w.record(now, amount)
				history[key] = append(history[key], spent{now, amount})
				unlock()
			}
		})
	}
	if moved == 0 {
		t.Fatal("no key ever left the overflow window")
	}
}

// Two calls of one key while the key leaves the overflow window. The second
// one must see the amount of the first, whichever window it started with.
func TestVelocityTracker_LockWhileKeyMoves(t *testing.T) {
	setup := func() (v *velocityTracker, unlockOverflow func()) {
		v = newVelocityTracker()
		v.maxKeys = 1
		v.windowFor("a")
		w, unlock := v.lock("d")
		if w != v.overflow {
			t.Fatal("d should use the overflow window")
		}
		return v, unlock
	}
	sumOf := func(v *velocityTracker) <-chan float64 {
		sum := make(chan float64, 1)
		go func() {
			w, unlock := v.lock("d")
			defer unlock()
			s1, _, _, _ := w.aggregate(time.Now())
			sum <- s1
		}()
		time.Sleep(50 * time.Millisecond) // let it reach the lock
		return sum
	}

	// The first call still runs in the overflow window when the key moves.
	v, unlockOverflow := setup()
	expireOldest(v)
	sum := sumOf(v)
	released := time.Now()
	v.overflow.record(released, 4000)
	unlockOverflow()
	if got := <-sum; got != 4000 {
		t.Errorf("call in the new window: sum = %v, want 4000", got)
	}
	// The key may be dropped 24 hours after last. The call records its amount
	// after the wait, so last must not be the time before it.
	if last := v.order.Front().Value.(*velocityEntry).last; last.Before(released) {
		t.Errorf("last use of the key is %v before the end of the wait", released.Sub(last))
	}

	// The second call waits for the overflow window when the key moves.
	v, unlockOverflow = setup()
	sum = sumOf(v)
	expireOldest(v)
	v.windowFor("d").record(time.Now(), 4000)
	unlockOverflow()
	if got := <-sum; got != 4000 {
		t.Errorf("call that waited for the overflow window: sum = %v, want 4000", got)
	}

	// Later calls of the key do not wait for the overflow window.
	defer func() { v.overflow.opMu.Unlock() }()
	v.overflow.opMu.Lock()
	select {
	case <-sumOf(v):
	case <-time.After(5 * time.Second):
		t.Fatal("a call in the new window waited for the overflow window again")
	}
}

// Both handlers must use the lock that follows a key into its new window.
func TestVelocity_HandlersWhileKeyMoves(t *testing.T) {
	escalate := operationalPolicy("esc", domain.PolicyModeEnforcement, domain.EffectEscalate, "amount", 3000)
	escalate.Priority = 2
	velocityCap := operationalPolicy("cap", domain.PolicyModeEnforcement, domain.EffectDeny,
		"context.verified.agent_velocity.monetary_sum_1h", 5000)
	p := newOperationalTestProxy(t, []domain.Policy{velocityCap, escalate}, true)
	p.approverToken = "secret"
	v := p.velocity
	v.maxKeys = 1
	v.windowFor("a")
	if _, res := evaluateOperational(t, p, "first", 4000); res.ActionTaken != domain.ActionEscalated {
		t.Fatalf("first call: %q, want escalated", res.ActionTaken)
	}
	while := func(call func(), then func()) {
		w, unlock := v.lock("shadow-agent")
		if w != v.overflow {
			t.Fatal("the agent should use the overflow window")
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			call()
		}()
		time.Sleep(50 * time.Millisecond) // let it reach the lock
		then()
		unlock()
		<-done
	}

	// The approval waits for the overflow window when the agent moves.
	var own *velocityWindow
	while(func() { resolveEscalationRequest(t, p, "first", "approve") }, func() {
		expireOldest(v)
		own = v.windowFor("shadow-agent")
	})
	if own == v.overflow || len(own.events) != 1 || own.events[0].amount != 4000 {
		t.Errorf("events in the window of the agent = %v, want the approved 4000", own.events)
	}

	// The agent has moved, and an earlier call still runs in the overflow window.
	v = newVelocityTracker()
	v.maxKeys = 1
	p.velocity = v
	v.windowFor("a")
	var second domain.EvaluationResult
	while(func() {
		expireOldest(v)
		_, second = evaluateOperational(t, p, "second", 2000)
	}, func() { v.overflow.record(time.Now(), 4000) })
	if second.ActionTaken != domain.ActionDenied {
		t.Errorf("second call: %q, want denied, 4000 + 2000 is above 5000", second.ActionTaken)
	}
}

func TestVelocityKey(t *testing.T) {
	env := &domain.ActionEnvelope{AgentID: "ag1", SessionID: "s1", OrgID: "o1"}
	if velocityKey(env, "agent_id") != "ag1" {
		t.Error("agent_id keying")
	}
	if velocityKey(env, "session_id") != "s1" {
		t.Error("session_id keying")
	}
	if velocityKey(env, "org_id") != "o1" {
		t.Error("org_id keying")
	}
	if velocityKey(env, "bogus") != "ag1" {
		t.Error("unknown key-by should default to agent_id")
	}
}
