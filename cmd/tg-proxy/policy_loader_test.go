package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/llmguard"
)

const duplicateIdentityPolicy = `policy_id: shared-id
name: duplicate identity
version: 4
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
rules:
  - rule_id: %s
    name: test rule
    conditions: {field: amount, operator: gt, value: 0}
    effect: deny
    citation: {document_id: D, excerpt: X}
`

func TestProxyReloadRejectsDuplicatePolicyIdentity(t *testing.T) {
	dir := t.TempDir()
	for name, ruleID := range map[string]string{"first.yaml": "first", "second.yaml": "second"} {
		contents := strings.Replace(duplicateIdentityPolicy, "%s", ruleID, 1)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	p := &proxy{policyDir: dir}
	err := p.reload()
	if err == nil || !strings.Contains(err.Error(), "duplicate policy identity") {
		t.Fatalf("reload duplicate-identity error = %v", err)
	}
	if got := p.policyCount(); got != 0 {
		t.Fatalf("failed reload installed %d policies", got)
	}
}

func TestProxyReloadRejectsDuplicateRuleID(t *testing.T) {
	dir := t.TempDir()
	policy := strings.Replace(duplicateIdentityPolicy, "%s", "same", 1)
	policy = strings.Replace(policy, "    citation: {document_id: D, excerpt: X}\n", `    citation: {document_id: D, excerpt: X}
  - rule_id: same
    name: duplicate rule
    conditions: {field: amount, operator: gt, value: 1}
    effect: escalate
    citation: {document_id: D, excerpt: Y}
`, 1)
	if err := os.WriteFile(filepath.Join(dir, "duplicate-rules.yaml"), []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}

	p := &proxy{policyDir: dir}
	err := p.reload()
	if err == nil || !strings.Contains(err.Error(), "duplicate rule_id") {
		t.Fatalf("reload duplicate-rule error = %v", err)
	}
}

const judgedPolicy = `policy_id: judged
name: judged
version: %d
status: approved
mode: enforcement
scope:
  tool_names: [bash]
rules:
  - rule_id: judge
    name: judge
    conditions:
      llm_classify: {prompt_field: parameters.command, forbidden: [exfiltration], model: "m:1"}
    effect: deny
    citation: {document_id: D, excerpt: X}
`

// newJudgedProxy returns a proxy with one llm_classify policy on disk and a
// judge that answers "safe".
func newJudgedProxy(t *testing.T) (p *proxy, writePolicy func(version int)) {
	t.Helper()
	engine.SetLLMClassifyHook(func(context.Context, string, string, []string, string) (*llmguard.ClassifyResult, error) {
		return &llmguard.ClassifyResult{Category: "safe", Confidence: 1}, nil
	})
	t.Cleanup(func() { engine.SetLLMClassifyHook(nil) })
	p = newOperationalTestProxy(t, nil, false)
	p.policyDir = t.TempDir()
	return p, func(version int) {
		if err := os.WriteFile(filepath.Join(p.policyDir, "judged.yaml"), fmt.Appendf(nil, judgedPolicy, version), 0o600); err != nil {
			t.Error(err)
		}
	}
}

func evaluateJudged(t *testing.T, p *proxy) {
	req := httptest.NewRequest(http.MethodPost, "/evaluate", strings.NewReader(
		`{"agent_id":"a","session_id":"s","tool_name":"bash","parameters":{"command":"ls"}}`))
	rec := httptest.NewRecorder()
	p.evaluate(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
}

// judgeTraces reads the policy-set hash and the judge record of every trace.
func judgeTraces(t *testing.T, p *proxy) []domain.DecisionTrace {
	t.Helper()
	raw, err := os.ReadFile(p.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []domain.DecisionTrace
	for line := range strings.Lines(string(raw)) {
		var trace domain.DecisionTrace
		if err := json.Unmarshal([]byte(line), &trace); err != nil {
			t.Fatal(err)
		}
		if len(trace.JudgeEvaluations) != 1 {
			t.Fatalf("trace has %d judge records: %s", len(trace.JudgeEvaluations), line)
		}
		out = append(out, trace)
	}
	return out
}

// The key of the input hash is derived from the policy set, so a record must
// carry the key of the set that its trace names, also during a reload.
func TestReloadSwapsJudgeKeyWithPolicies(t *testing.T) {
	p, writePolicy := newJudgedProxy(t)
	writePolicy(1)
	if err := p.reload(); err != nil {
		t.Fatal(err)
	}
	const versions, workers = 60, 4
	var evaluations atomic.Int64
	// After workers+1 more evaluations, one of them started after the call, so
	// each policy set has a record.
	awaitEvaluation := func() {
		for end := evaluations.Load() + workers + 1; evaluations.Load() < end; {
			runtime.Gosched()
		}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					evaluateJudged(t, p)
					evaluations.Add(1)
					runtime.Gosched()
				}
			}
		})
		// An evaluation rarely starts in the moment of a swap. These readers
		// often do: between two halves of a swap, the evaluator of one policy
		// set would stand next to the hash of another.
		wg.Go(func() {
			sets := map[*engine.Evaluator]string{}
			for {
				select {
				case <-done:
					return
				default:
				}
				p.mu.RLock()
				eval, set := p.eval, p.policySetHash
				p.mu.RUnlock()
				if first, ok := sets[eval]; ok && first != set {
					t.Errorf("the evaluator of policy set %s is in use for %s", first, set)
					return
				}
				sets[eval] = set
				runtime.Gosched()
			}
		})
	}
	awaitEvaluation()
	for version := 2; version <= versions; version++ {
		writePolicy(version)
		if err := p.reload(); err != nil {
			t.Error(err)
		}
		awaitEvaluation()
	}
	close(done)
	wg.Wait()

	secret, err := readProxyJudgeSecret(p.auditPath + proxyJudgeKeySuffix)
	if err != nil {
		t.Fatal(err)
	}
	sets := map[string]bool{}
	for _, trace := range judgeTraces(t, p) {
		sets[trace.PolicySetHash] = true
		key := deriveProxyJudgeInputKey(secret, trace.PolicySetHash)
		record := trace.JudgeEvaluations[0]
		if record.InputKeyID != engine.JudgeInputKeyID(key) || record.InputHMAC != engine.JudgeInputHMAC(key, "ls", "") {
			t.Fatalf("policy set %s: record has the key %s, want %s", trace.PolicySetHash, record.InputKeyID, engine.JudgeInputKeyID(key))
		}
	}
	if len(sets) != versions {
		t.Errorf("records of %d policy sets, want %d", len(sets), versions)
	}
}

// A reload that cannot read the key must not go on with the key of the old set.
func TestReloadWithUnreadableJudgeKeyRecordsNoHash(t *testing.T) {
	p, writePolicy := newJudgedProxy(t)
	writePolicy(1)
	if err := p.reload(); err != nil {
		t.Fatal(err)
	}
	evaluateJudged(t, p)
	if err := os.WriteFile(p.auditPath+proxyJudgeKeySuffix, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	writePolicy(2)
	if err := p.reload(); err != nil {
		t.Fatal(err)
	}
	evaluateJudged(t, p)

	traces := judgeTraces(t, p)
	if len(traces) != 2 {
		t.Fatalf("got %d traces, want 2", len(traces))
	}
	if r := traces[0].JudgeEvaluations[0]; r.InputHMAC == "" || r.InputKeyID == "" {
		t.Errorf("the first record has no hash: %+v", r)
	}
	if r := traces[1].JudgeEvaluations[0]; r.InputHMAC != "" || r.InputKeyID != "" {
		t.Errorf("the record after the damaged key has a hash: %+v", r)
	}
}
