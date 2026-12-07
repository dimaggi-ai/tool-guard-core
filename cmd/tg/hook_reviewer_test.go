package main

// -escalation-reviewer may clear an escalation, and every review is written
// into the hash-chained audit record of the call. These tests pin when the
// reviewer runs, that every failure keeps the escalation, and that the review
// is covered by the chain hash.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

const reviewerGitPayload = `{"tool_name":"Bash","cwd":"/repo","tool_input":{"command":"git push origin feature"}}`

// writeReviewer writes an executable shell reviewer. It copies its stdin to
// <dir>/request.json so a test can read what the reviewer was given.
func writeReviewer(t *testing.T, body string) (path, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("reviewer fixtures are POSIX shell scripts")
	}
	dir = t.TempDir()
	path = filepath.Join(dir, "reviewer.sh")
	script := "#!/bin/sh\ncat > \"" + filepath.Join(dir, "request.json") + "\"\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write reviewer: %v", err)
	}
	return path, dir
}

func lastAuditRecord(t *testing.T, path string) domain.DecisionTrace {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	var last string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			last = sc.Text()
		}
	}
	if last == "" {
		t.Fatalf("audit log %s is empty", path)
	}
	var tr domain.DecisionTrace
	if err := json.Unmarshal([]byte(last), &tr); err != nil {
		t.Fatalf("decode audit record: %v", err)
	}
	return tr
}

func runReviewed(t *testing.T, payload, policy, reviewer string, extra ...string) (decision, reason, auditPath string) {
	t.Helper()
	auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	args := append([]string{"-policy", policy, "-audit-log", auditPath, "-escalation-reviewer", reviewer}, extra...)
	out, code := runHookStr(t, payload, args...)
	if code != 0 {
		t.Fatalf("hook must exit 0, got %d; output=%s", code, out)
	}
	decision, reason = hookDecisionReason(t, out)
	return decision, reason, auditPath
}

func TestHookReviewerLowScoreClearsEscalation(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	rev, dir := writeReviewer(t, `echo '{"score":0.03,"model":"m1","prompt_version":"v1","prompt_sha256":"abc"}'`)
	dec, reason, auditPath := runReviewed(t, reviewerGitPayload, pol, rev)
	if dec != "allow" {
		t.Fatalf("a score below the maximum must clear the escalation, got %q", dec)
	}
	if !strings.Contains(reason, "-escalation-reviewer") || !strings.Contains(reason, "git needs review") {
		t.Errorf("the reason must name the reviewer and keep the rule text, got %q", reason)
	}

	rec := lastAuditRecord(t, auditPath)
	if rec.Decision != domain.DecisionEscalated || rec.ActionTaken != domain.ActionAllowed {
		t.Errorf("record must keep the engine decision and the action taken: decision=%q action=%q", rec.Decision, rec.ActionTaken)
	}
	r := rec.DeepEvalResult
	if r == nil {
		t.Fatal("record has no deep_eval_result")
	}
	if r.Status != "ok" || r.Decision != "allow" || !r.DowngradeApplied || r.Model != "m1" ||
		r.PromptTemplateVer != "v1" || r.PromptSHA256 != "abc" || r.ReportedConfidence != 0.03 || r.ConfidenceThreshold != 0.10 {
		t.Errorf("unexpected review record: %+v", *r)
	}
	if r.Reasoning != "" {
		t.Errorf("free-text reasoning must not be stored, got %q", r.Reasoning)
	}
	if ok, why := chainIntact(t, auditPath); !ok {
		t.Errorf("chain with a review must verify: %s", why)
	}

	var req reviewerRequest
	raw, err := os.ReadFile(filepath.Join(dir, "request.json"))
	if err != nil {
		t.Fatalf("reviewer request not captured: %v", err)
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("reviewer request is not JSON: %v; raw=%s", err, raw)
	}
	if req.ToolName != "bash" || req.Cwd != "/repo" || len(req.EscalatedBy) != 1 || req.EscalatedBy[0] != "escalate-git" ||
		!strings.Contains(string(req.Parameters), "git push origin feature") {
		t.Errorf("unexpected reviewer request: %s", raw)
	}
}

func TestHookReviewerKeepsEscalation(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	cases := []struct {
		name, body, status, errClass string
		extra                        []string
	}{
		{"score above maximum", `echo '{"score":0.5,"model":"m1"}'`, "ok", "", nil},
		{"score equal to raised maximum stays allowed only at or below", `echo '{"score":0.31}'`, "ok", "", []string{"-escalation-reviewer-max-score", "0.30"}},
		{"non-zero exit", `echo '{"score":0.01}'; exit 3`, "error", "exit_3", nil},
		{"no score", `echo '{"model":"m1"}'`, "malformed", "no_score", nil},
		{"not JSON", `echo 'safe'`, "malformed", "no_score", nil},
		{"score out of range", `echo '{"score":-0.2}'`, "malformed", "score_out_of_range", nil},
		// A valid score followed by more than the 64 KiB limit must not clear the call.
		{"output over limit", `echo '{"score":0.01}'; head -c 70000 /dev/zero | tr '\0' x`, "malformed", "output_too_large", nil},
		{"timeout", `sleep 5; echo '{"score":0.01}'`, "timeout", "timeout", []string{"-escalation-reviewer-timeout", "200ms"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rev, _ := writeReviewer(t, tc.body)
			dec, _, auditPath := runReviewed(t, reviewerGitPayload, pol, rev, tc.extra...)
			if dec != "ask" {
				t.Fatalf("the escalation must stand, got %q", dec)
			}
			rec := lastAuditRecord(t, auditPath)
			r := rec.DeepEvalResult
			if r == nil {
				t.Fatal("record has no deep_eval_result")
			}
			if r.Status != tc.status || r.ErrClass != tc.errClass || r.Decision != "escalate" || r.DowngradeApplied {
				t.Errorf("unexpected review record: %+v", *r)
			}
			if rec.ActionTaken != domain.ActionEscalated {
				t.Errorf("action taken must stay escalated, got %q", rec.ActionTaken)
			}
		})
	}
}

func TestHookReviewerMissingProgramKeepsEscalation(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	dec, _, auditPath := runReviewed(t, reviewerGitPayload, pol, filepath.Join(t.TempDir(), "absent"))
	if dec != "ask" {
		t.Fatalf("a missing reviewer must keep the escalation, got %q", dec)
	}
	if r := lastAuditRecord(t, auditPath).DeepEvalResult; r == nil || r.Status != "error" || r.ErrClass != "exec_failed" {
		t.Errorf("unexpected review record: %+v", r)
	}
}

func TestHookReviewerNotCalledForAllowOrDeny(t *testing.T) {
	for _, tc := range []struct{ name, policy, payload, want string }{
		{"allow", hookAllowPolicy, escalateAsLsPayload, "allow"},
		{"deny", hookDenyPolicy, escalateAsRmPayload, "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rev, dir := writeReviewer(t, `echo '{"score":0}'`)
			dec, _, auditPath := runReviewed(t, tc.payload, writeHookPolicy(t, tc.policy), rev)
			if dec != tc.want {
				t.Fatalf("decision changed: got %q want %q", dec, tc.want)
			}
			if _, err := os.Stat(filepath.Join(dir, "request.json")); err == nil {
				t.Error("the reviewer must not run for a call the engine did not escalate")
			}
			if r := lastAuditRecord(t, auditPath).DeepEvalResult; r != nil {
				t.Errorf("no review may be recorded, got %+v", *r)
			}
		})
	}
}

func TestHookReviewerWithEscalateAsDeny(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	low, _ := writeReviewer(t, `echo '{"score":0.02}'`)
	if dec, _, _ := runReviewed(t, reviewerGitPayload, pol, low, "-escalate-as", "deny"); dec != "allow" {
		t.Errorf("a cleared escalation is an allow under -escalate-as deny too, got %q", dec)
	}
	high, _ := writeReviewer(t, `echo '{"score":0.9}'`)
	dec, _, auditPath := runReviewed(t, reviewerGitPayload, pol, high, "-escalate-as", "deny")
	if dec != "deny" {
		t.Errorf("a kept escalation must become deny under -escalate-as deny, got %q", dec)
	}
	rec := lastAuditRecord(t, auditPath)
	if rec.ActionTaken != domain.ActionDenied || rec.DeepEvalResult == nil || rec.DeepEvalResult.Decision != "escalate" {
		t.Errorf("unexpected record: action=%q review=%+v", rec.ActionTaken, rec.DeepEvalResult)
	}
}

func TestHookReviewerMaxScoreOutOfRangeKeepsEscalation(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	rev, dir := writeReviewer(t, `echo '{"score":0}'`)
	dec, _, auditPath := runReviewed(t, reviewerGitPayload, pol, rev, "-escalation-reviewer-max-score", "1.5")
	if dec != "ask" {
		t.Fatalf("an invalid maximum must keep the escalation, got %q", dec)
	}
	if _, err := os.Stat(filepath.Join(dir, "request.json")); err == nil {
		t.Error("the reviewer must not run with an invalid maximum")
	}
	if r := lastAuditRecord(t, auditPath).DeepEvalResult; r == nil || r.Status != "skipped" || r.ErrClass != "max_score_out_of_range" {
		t.Errorf("unexpected review record: %+v", r)
	}
}

func TestHookReviewerSkipsCallWithSeveralSpellings(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	rev, dir := writeReviewer(t, `echo '{"score":0}'`)
	// Two command spellings: the engine evaluates both, the reviewer would see one.
	payload := `{"tool_name":"Bash","tool_input":{"command":"git status","cmd":"git push --force origin main"}}`
	dec, _, auditPath := runReviewed(t, payload, pol, rev)
	if dec != "ask" {
		t.Fatalf("a call with several spellings must keep the escalation, got %q", dec)
	}
	if _, err := os.Stat(filepath.Join(dir, "request.json")); err == nil {
		t.Error("the reviewer must not run when the engine judged several spellings")
	}
	if r := lastAuditRecord(t, auditPath).DeepEvalResult; r == nil || r.Status != "skipped" || r.ErrClass != "multiple_parameter_variants" {
		t.Errorf("unexpected review record: %+v", r)
	}
}

func chainIntact(t *testing.T, path string) (bool, string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report, err := audit.VerifyChainFromReader(f)
	if err != nil {
		return false, err.Error()
	}
	return report.Intact, report.FailureReason
}

func TestHookReviewerRecordIsInsideChainHash(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	rev, _ := writeReviewer(t, `echo '{"score":0.03,"model":"m1"}'`)
	_, _, auditPath := runReviewed(t, reviewerGitPayload, pol, rev)
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"reported_confidence":0.03`, `"reported_confidence":0.93`, 1)
	if tampered == string(raw) {
		t.Fatalf("fixture did not contain the score field: %s", raw)
	}
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := chainIntact(t, auditPath); ok {
		t.Error("editing the review score must break the chain")
	}
}
