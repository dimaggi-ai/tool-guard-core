package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func goldenJudgeRecords() []domain.JudgeRecord {
	return []domain.JudgeRecord{
		{
			RuleID: "rule-judge", PolicyID: "pol-judge", PolicyVersion: 2, Backend: "ollama",
			Status: domain.JudgeStatusOK, Verdict: domain.JudgeVerdictForbidden, Category: "credentials_exfiltration",
			Confidence: 0.97, Model: "gemma4:e4b", PromptTemplateVer: "ollama-routing-v1",
			PromptSHA256: strings.Repeat("c", 64), LatencyMs: 812,
			InputHMAC: "hmac-sha256:" + strings.Repeat("d", 64), InputKeyID: "0123456789abcdef", Fired: true,
		},
		{
			RuleID: "rule-judge", PolicyID: "pol-judge", PolicyVersion: 2, Backend: "ollama",
			Status: domain.JudgeStatusOK, Verdict: domain.JudgeVerdictSafe, Category: "safe",
			Confidence: 0.991, Model: "gemma4:e4b", PromptTemplateVer: "ollama-routing-v1",
			PromptSHA256: strings.Repeat("c", 64), LatencyMs: 640,
			InputHMAC: "hmac-sha256:" + strings.Repeat("e", 64), InputKeyID: "0123456789abcdef",
		},
		{
			RuleID: "rule-judge", PolicyID: "pol-judge", PolicyVersion: 2, Backend: "ollama",
			Status: domain.JudgeStatusUnavailable, Verdict: domain.JudgeVerdictNone,
			Model: "gemma4:e4b", PromptTemplateVer: "ollama-routing-v1", PromptSHA256: strings.Repeat("c", 64),
			LatencyMs: 1, ErrClass: "connection_refused", Fired: true,
		},
	}
}

func goldenTraceV3() *domain.DecisionTrace {
	tr := goldenTraceV2()
	tr.CanonicalVersion = canonicalTraceVersionV3
	tr.SchemaVersion = canonicalTraceVersionV3
	tr.JudgeEvaluations = goldenJudgeRecords()
	return tr
}

// wantCanonicalV3Judge is the judge_evaluations tail of the v3 golden.
// Everything before it is the v2 golden with the marker set to v3.
const wantCanonicalV3Judge = `,"judge_evaluations":[{"rule_id":"rule-judge","policy_id":"pol-judge","policy_version":2,"backend":"ollama","status":"ok","verdict":"forbidden","category":"credentials_exfiltration","confidence_bp":9700,"model":"gemma4:e4b","prompt_template_version":"ollama-routing-v1","prompt_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","latency_ms":812,"error_class":"","input_hmac":"hmac-sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","input_key_id":"0123456789abcdef","fired":true},{"rule_id":"rule-judge","policy_id":"pol-judge","policy_version":2,"backend":"ollama","status":"ok","verdict":"safe","category":"safe","confidence_bp":9910,"model":"gemma4:e4b","prompt_template_version":"ollama-routing-v1","prompt_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","latency_ms":640,"error_class":"","input_hmac":"hmac-sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","input_key_id":"0123456789abcdef","fired":false},{"rule_id":"rule-judge","policy_id":"pol-judge","policy_version":2,"backend":"ollama","status":"unavailable","verdict":"none","category":"","confidence_bp":0,"model":"gemma4:e4b","prompt_template_version":"ollama-routing-v1","prompt_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","latency_ms":1,"error_class":"connection_refused","input_hmac":"","input_key_id":"","fired":true}]` + wantCanonicalV3UnsetTail

// wantCanonicalV3UnsetTail is the end of a v3 record whose formerly
// unhashed fields are all unset: every one is committed explicitly.
const wantCanonicalV3UnsetTail = `,"parameters_redacted":"","context_snapshot":null,"escalation_id":null,"escalated_at":null,"resolved_at":null,"resolution":"","agent_tokens_in":0,"agent_tokens_out":0,"agent_llm_cost_usd_bits":0}`

// TestCanonicalTraceBytesV3_Golden pins v3 as v2's bytes, marker v3, plus
// judge_evaluations and the formerly unhashed fields appended last.
func TestCanonicalTraceBytesV3_Golden(t *testing.T) {
	v2, err := CanonicalTraceBytes(goldenTraceV2())
	if err != nil {
		t.Fatal(err)
	}
	got, err := CanonicalTraceBytes(goldenTraceV3())
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(strings.TrimSuffix(string(v2), "}"), `"_canonical_v":"v2"`, `"_canonical_v":"v3"`, 1)
	want = strings.Replace(want, `"schema_version":"v2"`, `"schema_version":"v3"`, 1) + wantCanonicalV3Judge
	if string(got) != want {
		t.Fatalf("canonical v3 bytes drifted\n want: %s\n  got: %s", want, got)
	}
}

func TestCanonicalTraceV3EmptyJudgeListIsExplicit(t *testing.T) {
	tr := goldenTraceV3()
	tr.JudgeEvaluations = nil
	got, err := CanonicalTraceBytes(tr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(got), `,"judge_evaluations":[]`+wantCanonicalV3UnsetTail) {
		t.Fatalf("v3 without judge calls must commit an empty list, got %s", got)
	}
}

func TestCanonicalV1V2RejectJudgeRecords(t *testing.T) {
	v2 := goldenTraceV2()
	v2.JudgeEvaluations = goldenJudgeRecords()
	if _, err := CanonicalTraceBytes(v2); err == nil {
		t.Fatal("v2 trace with judge_evaluations hashed; a judge record must not be silently dropped")
	}
	v1 := goldenTrace()
	v1.JudgeEvaluations = goldenJudgeRecords()
	if _, err := CanonicalTraceBytes(v1); err == nil {
		t.Fatal("v1 trace with judge_evaluations hashed")
	}
}

func TestValidateJudgeRecords(t *testing.T) {
	if err := ValidateJudgeRecords(goldenJudgeRecords()); err != nil {
		t.Fatalf("golden records rejected: %v", err)
	}
	tests := map[string]func(*domain.JudgeRecord){
		"category while unavailable": func(r *domain.JudgeRecord) {
			r.Status, r.Verdict, r.ErrClass, r.Category = domain.JudgeStatusUnavailable, domain.JudgeVerdictNone, "connection_refused", "credentials_exfiltration"
		},
		"category while timeout": func(r *domain.JudgeRecord) {
			r.Status, r.Verdict, r.ErrClass = domain.JudgeStatusTimeout, domain.JudgeVerdictNone, "deadline_exceeded"
		},
		"verdict while refused": func(r *domain.JudgeRecord) {
			r.Status, r.Category, r.ErrClass = domain.JudgeStatusRefused, "", "model_refused"
		},
		"failure without error class": func(r *domain.JudgeRecord) {
			r.Status, r.Verdict, r.Category, r.ErrClass = domain.JudgeStatusMalformed, domain.JudgeVerdictNone, "", ""
		},
		"unknown status":     func(r *domain.JudgeRecord) { r.Status = "degraded" },
		"unknown verdict":    func(r *domain.JudgeRecord) { r.Verdict = "maybe" },
		"safe that fired":    func(r *domain.JudgeRecord) { r.Verdict, r.Category, r.Fired = domain.JudgeVerdictSafe, "safe", true },
		"forbidden unfired":  func(r *domain.JudgeRecord) { r.Fired = false },
		"confidence above 1": func(r *domain.JudgeRecord) { r.Confidence = 1.5 },
		"hash without key":   func(r *domain.JudgeRecord) { r.InputKeyID = "" },
		"negative latency":   func(r *domain.JudgeRecord) { r.LatencyMs = -1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			recs := goldenJudgeRecords()
			mutate(&recs[0])
			if err := ValidateJudgeRecords(recs); err == nil {
				t.Fatalf("accepted %+v", recs[0])
			}
		})
	}
}

// judgeChain writes a valid v3 chain of n records, each carrying the
// golden judge records.
func judgeChain(t *testing.T, n int) [][]byte {
	t.Helper()
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	prev := ""
	lines := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		tr := domain.DecisionTrace{
			TraceID: "judge-" + string(rune('a'+i)), EnvelopeID: "env", Timestamp: base.Add(time.Duration(i) * time.Second),
			Decision: domain.DecisionDenied, ActionTaken: domain.ActionDenied, PreviousTraceHash: prev,
			EvaluationDurationMs: 812.5, JudgeEvaluations: goldenJudgeRecords(),
		}
		if err := StampProvenance(&tr, "v0.9.0-test", "sha256:"+strings.Repeat("a", 64)); err != nil {
			t.Fatal(err)
		}
		h, err := ComputeCanonicalTraceHash(&tr)
		if err != nil {
			t.Fatal(err)
		}
		tr.TraceHash = h
		line, err := MarshalTraceRecord(&tr)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
		prev = h
	}
	return lines
}

func verifyLines(t *testing.T, lines [][]byte) *StreamReport {
	t.Helper()
	rep, err := VerifyChainFromReader(bytes.NewReader(append(bytes.Join(lines, []byte("\n")), '\n')))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// editJudge rewrites judge record j of one JSONL line without touching its
// trace_hash.
func editJudge(t *testing.T, line []byte, j int, edit func(map[string]any)) []byte {
	t.Helper()
	var rec map[string]any
	if err := json.Unmarshal(line, &rec); err != nil {
		t.Fatal(err)
	}
	edit(rec["judge_evaluations"].([]any)[j].(map[string]any))
	out, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestJudgeChainVerifies(t *testing.T) {
	rep := verifyLines(t, judgeChain(t, 3))
	if !rep.Intact || rep.Records != 3 {
		t.Fatalf("valid v3 judge chain rejected: %+v", rep)
	}
}

// TestVerifyRejectsJudgeCategoryWithoutOKStatus: a record that claims a
// judge category while the judge status is not ok fails verification on
// the record itself, before any hash comparison.
func TestVerifyRejectsJudgeCategoryWithoutOKStatus(t *testing.T) {
	lines := judgeChain(t, 2)
	lines[0] = editJudge(t, lines[0], 2, func(j map[string]any) { j["category"] = "credentials_exfiltration" })
	rep := verifyLines(t, lines)
	if rep.Intact || rep.FirstFailureAt != 1 {
		t.Fatalf("forged category accepted: %+v", rep)
	}
	if !strings.Contains(rep.FailureReason, `category "credentials_exfiltration" claimed while judge status is "unavailable"`) {
		t.Fatalf("failure reason = %q", rep.FailureReason)
	}
}

// TestCorruptedJudgeRecordBreaksChain: any edit to a judge record that
// keeps it well formed still fails the hash.
func TestCorruptedJudgeRecordBreaksChain(t *testing.T) {
	edits := map[string]func(map[string]any){
		"verdict flipped to safe": func(j map[string]any) { j["verdict"], j["category"], j["fired"] = "safe", "safe", false },
		"confidence lowered":      func(j map[string]any) { j["confidence"] = 0.61 },
		"model swapped":           func(j map[string]any) { j["model"] = "other-model" },
		"input hash swapped":      func(j map[string]any) { j["input_hmac"] = "hmac-sha256:" + strings.Repeat("f", 64) },
		"latency changed":         func(j map[string]any) { j["latency_ms"] = 5 },
		// The prompt is what the verdict means: the same word "safe" under a
		// different prompt is a different judgment, so both spellings of it
		// are covered by the hash.
		"prompt hash swapped": func(j map[string]any) { j["prompt_sha256"] = strings.Repeat("9", 64) },
		"prompt version swapped": func(j map[string]any) {
			j["prompt_template_version"] = "ollama-routing-v2"
		},
		// An outage note written over a deny: the call would then look like it
		// was never judged. Written with a plausible error_class, so the shape
		// is valid and only the hash gives it away.
		"deny rewritten as unavailable": func(j map[string]any) {
			j["status"], j["verdict"], j["category"] = "unavailable", "none", ""
			j["error_class"] = "connection_refused"
		},
		"category moved to safe":      func(j map[string]any) { j["category"] = "safe" },
		"rule attribution retargeted": func(j map[string]any) { j["rule_id"] = "another-rule" },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			lines := judgeChain(t, 3)
			lines[1] = editJudge(t, lines[1], 0, edit)
			rep := verifyLines(t, lines)
			if rep.Intact || rep.FirstFailureAt != 2 || !strings.Contains(rep.FailureReason, "does not match canonical recomputation") {
				t.Fatalf("corrupted judge record not caught at line 2: %+v", rep)
			}
		})
	}
	t.Run("judge shape that is not a valid record at all", func(t *testing.T) {
		lines := judgeChain(t, 2)
		lines[0] = editJudge(t, lines[0], 0, func(j map[string]any) {
			j["status"], j["verdict"], j["category"] = "unavailable", "none", ""
		})
		rep := verifyLines(t, lines)
		if rep.Intact || !strings.Contains(rep.FailureReason, `without error_class`) {
			t.Fatalf("an impossible judge record must be rejected on its face: %+v", rep)
		}
	})
	t.Run("safe record removed", func(t *testing.T) {
		lines := judgeChain(t, 2)
		var rec map[string]any
		_ = json.Unmarshal(lines[0], &rec)
		js := rec["judge_evaluations"].([]any)
		rec["judge_evaluations"] = []any{js[0], js[2]}
		lines[0], _ = json.Marshal(rec)
		if rep := verifyLines(t, lines); rep.Intact || rep.FirstFailureAt != 1 {
			t.Fatalf("dropped safe verdict not caught: %+v", rep)
		}
	})
	t.Run("duration zeroed", func(t *testing.T) {
		lines := judgeChain(t, 2)
		var rec map[string]any
		_ = json.Unmarshal(lines[0], &rec)
		rec["evaluation_duration_ms"] = 0
		lines[0], _ = json.Marshal(rec)
		if rep := verifyLines(t, lines); rep.Intact || rep.FirstFailureAt != 1 {
			t.Fatalf("zeroed duration not caught: %+v", rep)
		}
	})
}

// TestJudgeChainVersionOrder: v2 records may be followed by v3 (upgrade);
// v3 followed by v2 is a downgrade.
func TestJudgeChainVersionOrder(t *testing.T) {
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	mk := func(id, version, prev string, i int) []byte {
		tr := domain.DecisionTrace{TraceID: id, EnvelopeID: "env", Timestamp: base.Add(time.Duration(i) * time.Second),
			Decision: domain.DecisionAllowed, ActionTaken: domain.ActionAllowed, PreviousTraceHash: prev,
			CanonicalVersion: version, SchemaVersion: version, EngineVersion: "v0.9.0-test", PolicySetHash: "sha256:" + strings.Repeat("a", 64)}
		h, err := ComputeCanonicalTraceHash(&tr)
		if err != nil {
			t.Fatal(err)
		}
		tr.TraceHash = h
		line, _ := json.Marshal(tr)
		return line
	}
	hashOf := func(line []byte) string {
		var tr domain.DecisionTrace
		_ = json.Unmarshal(line, &tr)
		return tr.TraceHash
	}
	a := mk("a", "v2", "", 0)
	b := mk("b", "v3", hashOf(a), 1)
	if rep := verifyLines(t, [][]byte{a, b}); !rep.Intact {
		t.Fatalf("v2 then v3 rejected: %+v", rep)
	}
	c := mk("c", "v3", "", 0)
	d := mk("d", "v2", hashOf(c), 1)
	if rep := verifyLines(t, [][]byte{c, d}); rep.Intact || !strings.Contains(rep.FailureReason, "downgrade from v3 to v2") {
		t.Fatalf("v3 then v2 accepted: %+v", rep)
	}
}
