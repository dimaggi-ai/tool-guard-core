package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func verifyReport(t *testing.T, args ...string) (int, audit.StreamReport) {
	t.Helper()
	code, out := captureSimulateOutput(t, func() int { return cmdVerify(args) })
	var rep audit.StreamReport
	if len(bytes.TrimSpace(out)) > 0 {
		if err := json.Unmarshal(out, &rep); err != nil {
			t.Fatalf("verify output %q: %v", out, err)
		}
	}
	return code, rep
}

func hookLogOf(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hook-audit.jsonl")
	for i := 0; i < n; i++ {
		env := auditEnv("env-" + string(rune('a'+i)))
		env.ParametersRedacted = json.RawMessage(`{"command":"echo ` + string(rune('0'+i)) + `"}`)
		if err := appendHookAudit(path, env, nil, "allow", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n"))
}

func writeLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	if err := os.WriteFile(path, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestVerifyHookLogDetectsEditOfFormerlyUnhashedFields is D-1 through the CLI:
// a log written by tg hook, record 2 of 3 edited in fields canonical v1/v2
// leave outside the hash. tg verify must exit 5.
func TestVerifyHookLogDetectsEditOfFormerlyUnhashedFields(t *testing.T) {
	edits := map[string]func(map[string]any){
		"escalation fields and tokens added": func(r map[string]any) {
			r["resolution"] = "approved"
			r["escalation_id"] = "esc-forged-123"
			r["agent_tokens_in"] = 999999
		},
		"redacted parameters changed": func(r map[string]any) { r["parameters_redacted"] = "Zm9yZ2Vk" },
		"context snapshot added": func(r map[string]any) {
			r["context_snapshot"] = map[string]any{"customer_tier": "forged_admin", "cumulative_amount": 999999}
		},
		"cost added": func(r map[string]any) { r["agent_llm_cost_usd"] = 12345.67 },
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			path := hookLogOf(t, 3)
			if code, rep := verifyReport(t, "-file", path); code != 0 || strings.Contains(rep.Note, "outside the trace hash") {
				t.Fatalf("unedited log: exit %d %+v", code, rep)
			}
			lines := readLines(t, path)
			var rec map[string]any
			if err := json.Unmarshal(lines[1], &rec); err != nil {
				t.Fatal(err)
			}
			edit(rec)
			lines[1], _ = json.Marshal(rec)
			writeLines(t, path, lines)
			code, rep := verifyReport(t, "-file", path)
			if code != 5 || rep.Intact || rep.FirstFailureAt != 2 {
				t.Fatalf("edited log: exit %d %+v", code, rep)
			}
		})
	}
	t.Run("duplicate decision key", func(t *testing.T) {
		path := hookLogOf(t, 3)
		lines := readLines(t, path)
		lines[1] = append([]byte(`{"decision":"denied","action_taken":"denied",`), lines[1][1:]...)
		writeLines(t, path, lines)
		if code, rep := verifyReport(t, "-file", path); code != 5 || !strings.Contains(rep.FailureReason, "duplicate JSON key") {
			t.Fatalf("duplicate keys: exit %d %+v", code, rep)
		}
	})
}

// TestVerifyExpectHashDetectsTailTruncation is D-2: deleting the newest
// records leaves an intact shorter chain. -expect-hash with a tail_hash saved
// earlier detects it, and still accepts records appended after that tail.
func TestVerifyExpectHashDetectsTailTruncation(t *testing.T) {
	path := hookLogOf(t, 3)
	code, full := verifyReport(t, "-file", path)
	if code != 0 || full.Records != 3 {
		t.Fatalf("full log: exit %d %+v", code, full)
	}
	lines := readLines(t, path)
	var second struct {
		TraceHash string `json:"trace_hash"`
	}
	if err := json.Unmarshal(lines[1], &second); err != nil {
		t.Fatal(err)
	}

	if code, rep := verifyReport(t, "-file", path, "-expect-hash", full.Tail); code != 0 || !strings.Contains(rep.Note, "record 3 of 3") {
		t.Fatalf("pinned tail present: exit %d %+v", code, rep)
	}
	// A pin saved after record 2 still verifies once record 3 is appended.
	if code, rep := verifyReport(t, "-file", path, "-expect-hash", second.TraceHash); code != 0 || !strings.Contains(rep.Note, "record 2 of 3") {
		t.Fatalf("earlier pin: exit %d %+v", code, rep)
	}

	truncated := filepath.Join(t.TempDir(), "truncated.jsonl")
	writeLines(t, truncated, lines[:2])
	if code, rep := verifyReport(t, "-file", truncated); code != 0 || !rep.Intact {
		t.Fatalf("without a pin, a truncated log is intact by construction: exit %d %+v", code, rep)
	}
	if code, rep := verifyReport(t, "-file", truncated, "-expect-hash", full.Tail); code != 5 || rep.Intact || !strings.Contains(rep.FailureReason, "not in the log") {
		t.Fatalf("truncated log with pin: exit %d %+v", code, rep)
	}

	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, rep := verifyReport(t, "-file", empty); code != 0 || !strings.Contains(rep.Note, "No records") {
		t.Fatalf("empty log: exit %d %+v", code, rep)
	}
	if code, _ := verifyReport(t, "-file", empty, "-expect-hash", full.Tail); code != 5 {
		t.Fatalf("empty log with pin: exit %d, want 5", code)
	}

	for _, bad := range []string{"", "sha256:abc", strings.ToUpper(full.Tail), strings.TrimPrefix(full.Tail, "sha256:")} {
		if code, _ := verifyReport(t, "-file", path, "-expect-hash", bad); code != 2 {
			t.Fatalf("malformed pin %q: exit %d, want 2", bad, code)
		}
	}

	if code := runExport([]string{"-file", truncated, "-expect-hash", full.Tail}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("export of truncated log with pin: exit %d, want 1", code)
	}
}

// v2Record builds one record the way a 0.8.1 writer does: canonical v2 with
// v2 provenance.
func v2Record(t *testing.T, id, prev string, at time.Time) ([]byte, string) {
	t.Helper()
	tr := domain.DecisionTrace{
		TraceID: id, EnvelopeID: "env-" + id, SessionID: "s", ToolName: "Bash", ToolGroup: "shell",
		Timestamp: at, Decision: domain.DecisionAllowed, ActionTaken: domain.ActionAllowed,
		Mode: domain.PolicyModeEnforcement, PreviousTraceHash: prev,
		CanonicalVersion: "v2", SchemaVersion: "v2",
		EngineVersion: "v0.8.1", PolicySetHash: "sha256:" + strings.Repeat("a", 64),
		ParametersRedacted: []byte(`{"command":"ls"}`),
	}
	h, err := audit.ComputeCanonicalTraceHash(&tr)
	if err != nil {
		t.Fatal(err)
	}
	tr.TraceHash = h
	line, err := audit.MarshalTraceRecord(&tr)
	if err != nil {
		t.Fatal(err)
	}
	return line, h
}

// TestMixedV2V3HookLog is D-3: one log written first by a 0.8.1 writer (v2)
// and then by this writer (v3) verifies; a rollback that appends v2 after v3
// is rejected, and this writer refuses to extend such a log.
func TestMixedV2V3HookLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hook-audit.jsonl")
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	a, ha := v2Record(t, "a", "", base)
	b, _ := v2Record(t, "b", ha, base.Add(time.Second))
	writeLines(t, path, [][]byte{a, b})

	code, rep := verifyReport(t, "-file", path)
	if code != 0 || !strings.Contains(rep.Note, "outside the trace hash") || !strings.Contains(rep.Note, "parameters_redacted (2 records)") {
		t.Fatalf("v2 log written by 0.8.1: exit %d %+v", code, rep)
	}

	for i := 0; i < 2; i++ {
		if err := appendHookAudit(path, auditEnv("env-v3"), nil, "allow", "ok"); err != nil {
			t.Fatalf("v3 append after v2 records: %v", err)
		}
	}
	code, rep = verifyReport(t, "-file", path)
	if code != 0 || rep.Records != 4 || !strings.Contains(rep.Note, "parameters_redacted (2 records)") {
		t.Fatalf("v2 then v3: exit %d %+v", code, rep)
	}

	// Rollback: an old writer appends a v2 record linked to the v3 tail.
	lines := readLines(t, path)
	rollback, _ := v2Record(t, "rollback", rep.Tail, base.Add(time.Hour))
	writeLines(t, path, append(lines, rollback))
	code, rep = verifyReport(t, "-file", path)
	if code != 5 || !strings.Contains(rep.FailureReason, "downgrade from v3 to v2") || rep.FirstFailureAt != 5 {
		t.Fatalf("v3 then v2: exit %d %+v", code, rep)
	}
	if err := appendHookAudit(path, auditEnv("env-after-rollback"), nil, "allow", "ok"); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("writer extended a downgraded chain: %v", err)
	}

	// A 0.8.1 verifier reads a v3 record as an unsupported version; this
	// build reports the same text for a version it does not know.
	future := bytes.Replace(lines[2], []byte(`"_canonical_v":"v3"`), []byte(`"_canonical_v":"v4"`), 1)
	unknownVersion := filepath.Join(t.TempDir(), "future.jsonl")
	writeLines(t, unknownVersion, [][]byte{lines[0], lines[1], future})
	if code, rep := verifyReport(t, "-file", unknownVersion); code != 5 || !strings.Contains(rep.FailureReason, `unsupported canonical trace version "v4"`) {
		t.Fatalf("unknown version: exit %d %+v", code, rep)
	}
}
