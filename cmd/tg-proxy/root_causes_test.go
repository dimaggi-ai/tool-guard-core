package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// ── H8: tg-proxy duplicate JSON key rejection ──────────────────────────────

func TestEvaluate_RejectsDuplicateJSONKeys(t *testing.T) {
	pol := operationalPolicy("allow-refund", domain.PolicyModeEnforcement, domain.EffectDeny, "amount", 5000)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, false)

	cases := []struct {
		name string
		body string
	}{
		{
			name: "duplicate nested parameter amount",
			body: `{"envelope_id":"dup-1","agent_id":"a1","tool_name":"issue_refund","tool_group":"monetary_outflow","parameters":{"amount":10000,"amount":10}}`,
		},
		{
			name: "duplicate top-level tool_name",
			body: `{"envelope_id":"dup-2","agent_id":"a1","tool_name":"drop_db","tool_name":"read_doc","parameters":{}}`,
		},
		{
			name: "case-folded top-level tool_name",
			body: `{"envelope_id":"dup-3","agent_id":"a1","tool_name":"drop_db","Tool_Name":"read_doc","parameters":{}}`,
		},
		{
			name: "case-folded context verified field",
			body: `{"envelope_id":"dup-4","agent_id":"a1","tool_name":"issue_refund","context":{"verified":{"customer_tier":"vip","Customer_Tier":"free"}}}`,
		},
		{
			name: "duplicate inside nested array object",
			body: `{"envelope_id":"dup-5","agent_id":"a1","tool_name":"issue_refund","parameters":{"items":[{"amount":10000,"amount":1}]}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			p.evaluate(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "duplicate JSON key") {
				t.Fatalf("expected duplicate JSON key message, got: %s", rec.Body.String())
			}
		})
	}
}

// ── H6: Bounded memory & O(1) CPU for rateLimiter & velocityTracker ────────

func TestRateLimiter_BoundedMemoryAndO1AtCap(t *testing.T) {
	r := newRateLimiter(10, 5)
	r.maxKeys = 500
	r.idleEvict = time.Hour // all keys stay active

	const totalKeys = 100_000
	start := time.Now()
	allowedNew := 0
	deniedNew := 0
	for i := 0; i < totalKeys; i++ {
		if r.allow(fmt.Sprintf("agent-%d", i)) {
			allowedNew++
		} else {
			deniedNew++
		}
	}
	elapsed := time.Since(start)
	if r.stats() > r.maxKeys {
		t.Fatalf("rateLimiter exceeded maxKeys: got %d, cap %d", r.stats(), r.maxKeys)
	}
	if allowedNew != r.maxKeys {
		t.Fatalf("allowedNew = %d, want %d", allowedNew, r.maxKeys)
	}
	if deniedNew != totalKeys-r.maxKeys {
		t.Fatalf("deniedNew = %d, want %d", deniedNew, totalKeys-r.maxKeys)
	}
	// Existing active key must NOT have been evicted and can consume its remaining burst.
	if !r.allow("agent-0") {
		t.Fatal("existing active key agent-0 was evicted or denied despite remaining burst")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("100k calls at cap took %s, expected O(1) per call", elapsed)
	}

	// Now verify expired entries ARE evicted in O(1).
	r2 := newRateLimiter(10, 5)
	r2.maxKeys = 100
	r2.idleEvict = time.Nanosecond
	for i := 0; i < 200; i++ {
		r2.allow(fmt.Sprintf("k-%d", i))
		if i == 99 {
			time.Sleep(time.Millisecond)
		}
	}
	if r2.stats() > r2.maxKeys {
		t.Fatalf("rateLimiter exceeded maxKeys after idle eviction: got %d, cap %d", r2.stats(), r2.maxKeys)
	}
}

func TestVelocityTracker_BoundedMemoryPreservesActiveSpend(t *testing.T) {
	v := newVelocityTracker()
	v.maxKeys = 500
	v.idleEvict = time.Hour

	now := time.Now().UTC()
	// Fill active keys and record spend on key 0.
	w0 := v.windowFor("agent-0")
	w0.record(now, 4200)
	for i := 1; i < v.maxKeys; i++ {
		v.windowFor(fmt.Sprintf("agent-%d", i))
	}

	// Flood 100k additional distinct keys — map must stay strictly <= maxKeys
	// and must complete quickly (O(1) per lookup).
	start := time.Now()
	var overflowWindow *velocityWindow
	for i := v.maxKeys; i < 100_000; i++ {
		w := v.windowFor(fmt.Sprintf("agent-%d", i))
		if w == nil {
			t.Fatalf("nil window for overflow key %d", i)
		}
		if overflowWindow == nil {
			overflowWindow = w
		} else if w != overflowWindow {
			t.Fatalf("overflow keys did not share overflow window")
		}
	}
	elapsed := time.Since(start)
	if v.stats() > v.maxKeys {
		t.Fatalf("velocityTracker exceeded maxKeys: got %d, cap %d", v.stats(), v.maxKeys)
	}
	// Active key 0's spend history must NEVER be erased!
	s1, _, _, _ := v.windowFor("agent-0").aggregate(now)
	if s1 != 4200 {
		t.Fatalf("active key agent-0 spend = %v, want 4200 (must not be evicted)", s1)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("100k lookups at cap took %s, expected O(1) per call", elapsed)
	}
}

// ── H7: Velocity tracker bypasses ──────────────────────────────────────────

func TestVelocity_SpoofedClientVelocityOverwritten(t *testing.T) {
	pol := operationalPolicy("vel-cap", domain.PolicyModeEnforcement, domain.EffectDeny,
		"context.verified.agent_velocity.monetary_sum_1h", 500)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, true)

	// Spend $400 legitimately.
	status, res := evaluateOperational(t, p, "vel-legit-1", 400)
	if status != http.StatusOK || res.ActionTaken != domain.ActionAllowed {
		t.Fatalf("first $400 call: status=%d action=%q, want 200/allowed", status, res.ActionTaken)
	}

	// Attacker tries to spend $200 more (total $600 > $500) while spoofing
	// context.verified.agent_velocity = {0, 0}. Must be DENIED.
	body := `{
		"envelope_id": "vel-spoof-2",
		"agent_id": "shadow-agent",
		"tool_name": "issue_refund",
		"tool_group": "monetary_outflow",
		"parameters": {"amount": 200},
		"context": {
			"verified": {
				"agent_velocity": {
					"monetary_sum_1h": 0,
					"monetary_count_1h": 0,
					"monetary_sum_24h": 0,
					"monetary_count_24h": 0
				}
			}
		}
	}`
	req := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(body))
	rec := httptest.NewRecorder()
	p.evaluate(rec, req)
	var out domain.EvaluationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if rec.Code != http.StatusOK || out.ActionTaken != domain.ActionDenied {
		t.Fatalf("spoofed velocity call: status=%d action=%q, want 200/denied", rec.Code, out.ActionTaken)
	}
}

// The tracker knows no token or LLM cost figures, so it must leave the
// caller's values for policies such as llm_token_spend_guard.yaml.
func TestVelocity_KeepsCallerTokenAndCostFigures(t *testing.T) {
	for _, field := range []string{"token_count_1h", "token_count_24h", "llm_cost_usd_1h", "llm_cost_usd_24h"} {
		t.Run(field, func(t *testing.T) {
			pol := operationalPolicy("llm-cap", domain.PolicyModeEnforcement, domain.EffectDeny,
				"context.verified.agent_velocity."+field, 300)
			p := newOperationalTestProxy(t, []domain.Policy{pol}, true)
			for _, tc := range []struct {
				value int
				want  domain.ActionTaken
			}{{299, domain.ActionAllowed}, {301, domain.ActionDenied}} {
				body := fmt.Sprintf(`{"envelope_id":"llm-%d","agent_id":"a","tool_name":"issue_refund","tool_group":"monetary_outflow",
					"parameters":{"amount":1},"context":{"verified":{"agent_velocity":{"%s":%d}}}}`, tc.value, field, tc.value)
				rec := httptest.NewRecorder()
				p.evaluate(rec, httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(body)))
				var out domain.EvaluationResult
				if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if rec.Code != http.StatusOK || out.ActionTaken != tc.want {
					t.Errorf("%s=%d: status=%d action=%q, want 200/%s", field, tc.value, rec.Code, out.ActionTaken, tc.want)
				}
			}
		})
	}
}

func TestVelocity_ConcurrentBurstCannotRacePastCap(t *testing.T) {
	pol := operationalPolicy("vel-cap", domain.PolicyModeEnforcement, domain.EffectDeny,
		"context.verified.agent_velocity.monetary_sum_1h", 500)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, true)

	const goroutines = 20
	var (
		wg      sync.WaitGroup
		allowed atomic.Int32
		denied  atomic.Int32
	)
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf(
				`{"envelope_id":"race-%d","agent_id":"burst-agent","tool_name":"issue_refund","tool_group":"monetary_outflow","parameters":{"amount":100}}`,
				idx,
			)
			req := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(body))
			rec := httptest.NewRecorder()
			p.evaluate(rec, req)
			var out domain.EvaluationResult
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Errorf("goroutine %d decode error: %v", idx, err)
				return
			}
			switch out.ActionTaken {
			case domain.ActionAllowed:
				allowed.Add(1)
			case domain.ActionDenied:
				denied.Add(1)
			default:
				t.Errorf("goroutine %d unexpected action %q", idx, out.ActionTaken)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if allowed.Load() != 5 || denied.Load() != 15 {
		t.Fatalf("concurrent burst: allowed=%d denied=%d, want 5/15", allowed.Load(), denied.Load())
	}
}

func TestVelocity_ApprovedEscalationCountsTowardCap(t *testing.T) {
	escalatePol := operationalPolicy("esc-over-300", domain.PolicyModeEnforcement, domain.EffectEscalate, "amount", 300)
	escalatePol.Priority = 2
	velPol := operationalPolicy("vel-cap-500", domain.PolicyModeEnforcement, domain.EffectDeny,
		"context.verified.agent_velocity.monetary_sum_1h", 500)
	velPol.Priority = 1

	p := newOperationalTestProxy(t, []domain.Policy{velPol, escalatePol}, true)
	p.approverToken = "secret"

	// Call 1: $400 -> escalated (202), NOT yet counted.
	status, res := evaluateOperational(t, p, "esc-vel-1", 400)
	if status != http.StatusAccepted || res.ActionTaken != domain.ActionEscalated {
		t.Fatalf("call 1: status=%d action=%q, want 202/escalated", status, res.ActionTaken)
	}

	// Denied escalation ($400) must NOT count toward velocity.
	status, res = evaluateOperational(t, p, "esc-vel-denied", 400)
	if status != http.StatusAccepted || res.ActionTaken != domain.ActionEscalated {
		t.Fatalf("denied-to-be call: status=%d action=%q, want 202/escalated", status, res.ActionTaken)
	}
	denyRec := resolveEscalationRequest(t, p, "esc-vel-denied", "deny")
	if denyRec.Code != http.StatusOK {
		t.Fatalf("deny escalation status = %d, want 200; body=%s", denyRec.Code, denyRec.Body.String())
	}

	// Approve call 1 ($400) -> MUST be recorded into velocity window!
	appRec := resolveEscalationRequest(t, p, "esc-vel-1", "approve")
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve escalation status = %d, want 200; body=%s", appRec.Code, appRec.Body.String())
	}

	// Call 2: $200 (below $300 escalation trigger, but $400+$200 = $600 > $500 velocity cap!)
	// MUST be DENIED.
	status, res = evaluateOperational(t, p, "esc-vel-2", 200)
	if status != http.StatusOK || res.ActionTaken != domain.ActionDenied {
		t.Fatalf("post-approval $200 call: status=%d action=%q, want 200/denied", status, res.ActionTaken)
	}
}

// ── H9: Audit permissions, monotonic rotation, shutdown FD, reaper locking ─

func TestAudit_PermissionsAndMonotonicRotation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested-audit")
	active := filepath.Join(dir, "decisions.jsonl")
	p := &proxy{
		auditPath:        active,
		auditSyncMode:    "every",
		auditRotateBytes: 1,
		auditRotation:    platformAuditRotationOps(),
		engineVersion:    "test",
	}
	if err := p.openAuditLog(); err != nil {
		t.Fatalf("openAuditLog: %v", err)
	}
	defer p.closeAuditLog()

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("audit dir perm = %o, want 0700", perm)
		}
		fileInfo, err := os.Stat(active)
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("audit file perm = %o, want 0600", perm)
		}
	}

	// Plant a rotated segment at .3 (leaving .1 and .2 absent) AND a directory at .5.
	// Rotation must choose maxExistingIndex + 1 (not backfill .1), and
	// auditCandidatesNewestFirst must skip directories.
	if err := os.WriteFile(active+".3", []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(active+".5", 0o700); err != nil {
		t.Fatal(err)
	}

	// Verify auditCandidatesNewestFirst skips the directory .5.
	for _, cand := range p.auditCandidatesNewestFirst() {
		if cand == active+".5" {
			t.Fatalf("auditCandidatesNewestFirst included directory %s", cand)
		}
	}

	// Write two records so the second triggers pre-rotation.
	// nextRotationIndex sees .5 (directory) and picks .6 monotonically.
	for i := 0; i < 2; i++ {
		if err := p.appendTrace(&domain.DecisionTrace{
			TraceID:     fmt.Sprintf("trc-%d", i),
			Decision:    domain.DecisionAllowed,
			ActionTaken: domain.ActionAllowed,
		}); err != nil {
			t.Fatalf("appendTrace %d: %v", i, err)
		}
	}
	if _, err := os.Lstat(active + ".1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rotation backfilled .1 instead of advancing monotonically; lstat err = %v", err)
	}
	if _, err := os.Lstat(active + ".6"); err != nil {
		t.Fatalf("expected rotated segment at .6, lstat err = %v", err)
	}

	// closeAuditLog must close the CURRENT post-rotation handle.
	p.auditMu.Lock()
	currentHandle := p.auditLog
	p.auditMu.Unlock()
	p.closeAuditLog()
	if _, err := currentHandle.Write([]byte("x")); err == nil {
		t.Fatal("post-rotation audit handle remained open after closeAuditLog")
	}
}

func TestEscalationReaper_DoesNotHoldStoreMutexDuringAuditCallback(t *testing.T) {
	store := newEscalationStore()
	if e := store.add(envFor("due-1"), decisionFor(domain.DecisionEscalated), 15); e == nil {
		t.Fatal("add due-1 failed")
	}
	if e := store.add(envFor("active-2"), decisionFor(domain.DecisionEscalated), 15); e == nil {
		t.Fatal("add active-2 failed")
	}
	store.mu.Lock()
	store.entries["due-1"].ExpiresAt = time.Now().Add(-time.Second)
	store.mu.Unlock()

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)
		store.reapExpiredAudited(func(candidate *Escalation) error {
			close(entered)
			<-release
			return nil
		})
	}()

	<-entered
	// While beforeCommit is blocked simulating a slow fsync(), get() and list()
	// must NOT block on store.mu.
	nonBlocking := make(chan struct{})
	go func() {
		defer close(nonBlocking)
		if got := store.get("active-2"); got == nil {
			t.Errorf("store.get(active-2) returned nil")
		}
		if list := store.list(); len(list) != 2 {
			t.Errorf("store.list() len = %d, want 2", len(list))
		}
	}()

	select {
	case <-nonBlocking:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("store.mu was held across beforeCommit (deadlocked concurrent get/list)")
	}
	close(release)
	<-done

	if got := store.get("due-1"); got == nil || got.State != EscExpired {
		t.Fatalf("due-1 state = %#v, want expired", got)
	}
}

// ── C3 + Medium/Low tg-proxy fixes ─────────────────────────────────────────

func TestEvaluate_202ResponseHasNonNilRuleArraysAndOmitsNilCitations(t *testing.T) {
	pol := operationalPolicy("esc-no-cite", domain.PolicyModeEnforcement, domain.EffectEscalate, "amount", 50)
	pol.Rules[0].Citation = domain.Citation{} // empty citation -> PrimaryCitation nil or empty
	p := newOperationalTestProxy(t, []domain.Policy{pol}, false)

	// Also construct a direct escalation response check via a policy with empty RuleResults?
	// With matched rule, RuleResults is non-nil; let's verify JSON keys and types explicitly.
	body := `{"envelope_id":"esc-202-shape","agent_id":"a1","tool_name":"issue_refund","tool_group":"monetary_outflow","parameters":{"amount":100}}`
	req := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(body))
	rec := httptest.NewRecorder()
	p.evaluate(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body=%s", rec.Code, rec.Body.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode 202 body: %v", err)
	}
	if _, ok := raw["rule_results"].([]any); !ok {
		t.Fatalf("rule_results = %#v, want JSON array (never null)", raw["rule_results"])
	}
	if _, ok := raw["applied_rule_results"].([]any); !ok {
		t.Fatalf("applied_rule_results = %#v, want JSON array (never null)", raw["applied_rule_results"])
	}
	if v, exists := raw["primary_citation"]; exists && v == nil {
		t.Fatalf("primary_citation is explicit null; must be omitted when nil")
	}
	if v, exists := raw["applied_primary_citation"]; exists && v == nil {
		t.Fatalf("applied_primary_citation is explicit null; must be omitted when nil")
	}
}

func TestEvaluate_PollURLRoundTrip(t *testing.T) {
	pol := operationalPolicy("esc-poll-url", domain.PolicyModeEnforcement, domain.EffectEscalate, "amount", 50)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, false)

	// Same routes as main, so ServeMux path cleaning is exercised too.
	mux := http.NewServeMux()
	mux.HandleFunc("/evaluate", p.evaluate)
	mux.HandleFunc("/escalations/", p.escalationByID)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	client := srv.Client()
	client.Timeout = 5 * time.Second

	cases := []struct{ id, pollURL string }{
		{"plain-1", "/escalations/plain-1"},
		{"q?x=1", "/escalations/q%3Fx=1"},
		{"h#frag", "/escalations/h%23frag"},
		{"p%cent", "/escalations/p%25cent"},
		{"p%2Fslash", "/escalations/p%252Fslash"},
		{"s pace", "/escalations/s%20pace"},
		{"all ?#% end", "/escalations/all%20%3F%23%25%20end"},
		// Only an ID that is exactly "." or ".." is a dot segment.
		{"...", "/escalations/..."},
		{"..a", "/escalations/..a"},
		{"%2E%2E", "/escalations/%252E%252E"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"envelope_id": tc.id,
				"agent_id":    "a1",
				"tool_name":   "issue_refund",
				"tool_group":  "monetary_outflow",
				"parameters":  map[string]any{"amount": 100},
			})
			if err != nil {
				t.Fatalf("marshal envelope: %v", err)
			}
			resp, err := client.Post(srv.URL+"/evaluate", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatalf("POST /evaluate: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusAccepted {
				t.Fatalf("evaluate status = %d, want 202", resp.StatusCode)
			}
			var accepted struct {
				EscalationID string `json:"escalation_id"`
				PollURL      string `json:"poll_url"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&accepted); err != nil {
				t.Fatalf("decode 202 body: %v", err)
			}
			if accepted.EscalationID != tc.id {
				t.Errorf("escalation_id = %q, want raw ID %q", accepted.EscalationID, tc.id)
			}
			if accepted.PollURL != tc.pollURL {
				t.Errorf("poll_url = %q, want %q", accepted.PollURL, tc.pollURL)
			}

			pollURL, err := base.Parse(accepted.PollURL)
			if err != nil {
				t.Fatalf("resolve poll_url %q: %v", accepted.PollURL, err)
			}
			poll, err := client.Get(pollURL.String())
			if err != nil {
				t.Fatalf("GET %s: %v", pollURL, err)
			}
			defer poll.Body.Close()
			if poll.StatusCode != http.StatusOK {
				t.Fatalf("poll status = %d, want 200 for %s", poll.StatusCode, pollURL)
			}
			var got Escalation
			if err := json.NewDecoder(poll.Body).Decode(&got); err != nil {
				t.Fatalf("decode escalation: %v", err)
			}
			if got.ID != tc.id {
				t.Errorf("polled escalation ID = %q, want %q", got.ID, tc.id)
			}
		})
	}
}

func TestEvaluate_RejectsEnvelopeIDUnusableAsPathSegment(t *testing.T) {
	pol := operationalPolicy("allow-all", domain.PolicyModeEnforcement, domain.EffectDeny, "amount", 5000)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, false)

	for _, badID := range []string{"a/b", "a\\b", "../escape", ".", ".."} {
		body, _ := json.Marshal(map[string]any{
			"envelope_id": badID,
			"agent_id":    "a1",
			"tool_name":   "issue_refund",
			"parameters":  map[string]any{"amount": 10},
		})
		req := httptest.NewRequest(http.MethodPost, "/evaluate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		p.evaluate(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("envelope_id %q: status = %d, want 400; body=%s", badID, rec.Code, rec.Body.String())
		}
	}
}

func TestEvaluate_BodyErrorStatusCodes(t *testing.T) {
	pol := operationalPolicy("allow-all", domain.PolicyModeEnforcement, domain.EffectDeny, "amount", 5000)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, false)

	t.Run("oversized returns 413", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), (1<<20)+16)
		req := httptest.NewRequest(http.MethodPost, "/evaluate", bytes.NewReader(big))
		rec := httptest.NewRecorder()
		p.evaluate(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized status = %d, want 413", rec.Code)
		}
	})

	t.Run("non-MaxBytes read error returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/evaluate", io.NopCloser(errReader{err: errors.New("connection reset")}))
		rec := httptest.NewRecorder()
		p.evaluate(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("read error status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestEscalationResolve_BodyErrors(t *testing.T) {
	p := newOperationalTestProxy(t, nil, false)
	p.approverToken = "secret"
	if e := p.escalations.add(envFor("body-check"), decisionFor(domain.DecisionEscalated), 15); e == nil {
		t.Fatal("add failed")
	}

	t.Run("malformed JSON returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/escalations/body-check/approve", strings.NewReader("{bad json"))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		p.escalationByID(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("malformed body status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("oversized body returns 413", func(t *testing.T) {
		big := bytes.Repeat([]byte("x"), (1<<16)+64)
		req := httptest.NewRequest(http.MethodPost, "/escalations/body-check/approve", bytes.NewReader(big))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		p.escalationByID(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body status = %d, want 413; body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("empty body still succeeds", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/escalations/body-check/approve", nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		p.escalationByID(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("empty body status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	})
}

func TestReloadHandler_RequiresApproverTokenWhenConfigured(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "p.yaml")
	if err := os.WriteFile(polPath, []byte(`policy_id: p1
name: test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [read_doc]
rules:
  - rule_id: r1
    conditions: {field: tool_name, operator: eq, value: nope}
    effect: deny
    citation: {document_id: d, excerpt: e}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	p := &proxy{
		policyDir:     dir,
		auditPath:     auditPath,
		approverToken: "reload-secret",
	}

	// Missing token -> 401.
	req := httptest.NewRequest(http.MethodPost, "/reload", nil)
	rec := httptest.NewRecorder()
	p.reloadHandler(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}

	// Wrong token -> 401.
	req = httptest.NewRequest(http.MethodPost, "/reload", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	p.reloadHandler(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	// Valid token -> 200 + creates .judge-key.
	req = httptest.NewRequest(http.MethodPost, "/reload", nil)
	req.Header.Set("Authorization", "Bearer reload-secret")
	rec = httptest.NewRecorder()
	p.reloadHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(auditPath + proxyJudgeKeySuffix); err != nil {
		t.Fatalf("expected judge key file beside audit log: %v", err)
	}
}

func TestSelfProtectPaths_CoversAuditDirTokenFileAndToolsYAML(t *testing.T) {
	paths := selfProtectPaths("/etc/tg/policies", "/var/log/tg/decisions.jsonl", "/etc/tg/token", "/etc/tg/tools.yaml")
	want := []string{
		"/etc/tg/policies",
		"/var/log/tg/decisions.jsonl",
		filepath.Dir("/var/log/tg/decisions.jsonl"),
		"/etc/tg/token",
		"/etc/tg/tools.yaml",
	}
	for _, w := range want {
		found := false
		for _, got := range paths {
			if got == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("selfProtectPaths missing %q in %v", w, paths)
		}
	}
}

func TestEvaluate_TelemetryIncludesParametersRedacted(t *testing.T) {
	pol := operationalPolicy("allow-all", domain.PolicyModeEnforcement, domain.EffectDeny, "amount", 5000)
	p := newOperationalTestProxy(t, []domain.Policy{pol}, false)

	body := `{
		"envelope_id": "telemetry-1",
		"agent_id": "a1",
		"tool_name": "issue_refund",
		"tool_group": "monetary_outflow",
		"parameters": {"amount": 10},
		"parameters_redacted": {"amount": 10, "token": "[REDACTED]"}
	}`
	req := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(body))
	rec := httptest.NewRecorder()
	p.evaluate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	traces := readOperationalTraces(t, p)
	if len(traces) != 1 {
		t.Fatalf("traces = %d, want 1", len(traces))
	}
	if !strings.Contains(string(traces[0].ParametersRedacted), "[REDACTED]") {
		t.Fatalf("trace ParametersRedacted = %q, want redacted payload", string(traces[0].ParametersRedacted))
	}
}
