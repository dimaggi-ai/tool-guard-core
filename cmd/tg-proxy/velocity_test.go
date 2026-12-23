package main

import (
	"testing"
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

// A key above the limit spends in the overflow window. When a tracked key
// expires, the next key gets its own window. The amounts it spent before must
// still count, and only as long as they are inside the 24h window.
func TestVelocityTracker_KeepsOverflowAmounts(t *testing.T) {
	v := newVelocityTracker()
	v.maxKeys = 2
	expireOldest := func() {
		v.order.Back().Value.(*velocityEntry).last = time.Now().Add(-25 * time.Hour)
	}
	v.windowFor("a")
	v.windowFor("b")
	expireOldest()
	if w := v.windowFor("c"); w == v.overflow || w.shared != nil {
		t.Fatal("the overflow window was never used, so c needs a plain window of its own")
	}

	now := time.Now()
	v.windowFor("d").record(now, 4000)
	if v.windowFor("d") != v.overflow {
		t.Fatal("d should use the overflow window")
	}
	expireOldest()
	w := v.windowFor("d")
	if w == v.overflow || v.stats() != 2 {
		t.Fatalf("d should have its own window, with 2 keys tracked, got %d", v.stats())
	}
	w.record(now, 5)
	if s1, c1, s24, c24 := w.aggregate(now); s1 != 4005 || c1 != 2 || s24 != 4005 || c24 != 2 {
		t.Errorf("sums after the move = %v (%d), %v (%d), want 4005 (2) for both", s1, c1, s24, c24)
	}
	// The tracker does not know whose amount is in the overflow window, so the
	// next key that gets a window of its own counts it too.
	expireOldest()
	if _, _, s24, _ := v.windowFor("e").aggregate(now); s24 != 4000 {
		t.Errorf("24h sum of e = %v, want the 4000 of the overflow window", s24)
	}

	// After sharedUntil, amounts that other keys add there no longer count.
	later := w.sharedUntil
	v.overflow.record(later, 700)
	if s1, c1, s24, c24 := w.aggregate(later); s1 != 0 || c1 != 0 || s24 != 0 || c24 != 0 {
		t.Errorf("sums after sharedUntil = %v (%d), %v (%d), want 0", s1, c1, s24, c24)
	}
	v.overflowUsed = time.Now().Add(-velocitySharedFor)
	expireOldest()
	if v.windowFor("f").shared != nil {
		t.Error("f counts an overflow window that nobody used for 25 hours")
	}
}

// A call that started in the overflow window finishes before the next call of
// the same key reads its sums. Otherwise both could pass the same cap.
func TestVelocityWindow_LockWaitsForOverflow(t *testing.T) {
	overflow := &velocityWindow{}
	w := &velocityWindow{shared: overflow, sharedUntil: time.Now().Add(time.Hour)}
	unlock := overflow.lock()
	sum := make(chan float64)
	go func() {
		defer w.lock()()
		s1, _, _, _ := w.aggregate(time.Now())
		sum <- s1
	}()
	select {
	case <-sum:
		t.Fatal("the lock did not wait for the call in the overflow window")
	case <-time.After(50 * time.Millisecond):
	}
	overflow.record(time.Now(), 4000)
	unlock()
	if got := <-sum; got != 4000 {
		t.Errorf("sum = %v, want 4000", got)
	}

	// Later, the calls in the overflow window no longer hold up this key.
	w = &velocityWindow{shared: overflow, sharedUntil: time.Now()}
	defer overflow.lock()()
	done := make(chan struct{})
	go func() {
		w.lock()()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the lock waited although the overflow amounts no longer count")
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
