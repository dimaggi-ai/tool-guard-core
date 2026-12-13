package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
)

// -audit-required: a record that cannot be written turns an allow or an ask
// into a deny; a deny keeps its own reason.
func TestHookAuditRequired_WriteFailureDenies(t *testing.T) {
	deny := writeHookPolicy(t, hookDenyPolicy)
	ask := writeHookPolicy(t, hookAskPolicy)
	auditPath := t.TempDir() // a directory: every append fails
	for _, tc := range []struct {
		name, pol, command, want string
		auditReason              bool
	}{
		{"allow", deny, "ls", "deny", true},
		{"ask", ask, "git push", "deny", true},
		{"deny", deny, "rm -f x", "deny", false},
	} {
		out, code := runHookStr(t, hookBashStdin(t, tc.command), "-policy", tc.pol, "-audit-log", auditPath, "-audit-required")
		if code != 0 {
			t.Fatalf("%s: exit %d", tc.name, code)
		}
		dec, reason := hookDecisionReason(t, out)
		if dec != tc.want {
			t.Errorf("%s: decision %q, want %q; output=%s", tc.name, dec, tc.want, out)
		}
		hasAudit := strings.Contains(reason, "-audit-required") && strings.Contains(reason, auditPath)
		if hasAudit != tc.auditReason {
			t.Errorf("%s: audit-failure reason = %v, want %v; reason=%q", tc.name, hasAudit, tc.auditReason, reason)
		}
	}
}

// Without the flag the write stays best effort: the decision stands.
func TestHookAuditRequired_OffKeepsDecision(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	out, _ := runHookStr(t, hookBashStdin(t, "ls"), "-policy", pol, "-audit-log", t.TempDir())
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("best-effort audit: decision %q, want allow; output=%s", d, out)
	}
}

// Shadow mode never denies, so the flag has no effect there.
func TestHookAuditRequired_ShadowIgnored(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	out, _ := runHookStr(t, hookBashStdin(t, "ls"), "-policy", pol, "-mode", "shadow", "-audit-log", t.TempDir(), "-audit-required")
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("shadow: decision %q, want allow; output=%s", d, out)
	}
}

// The flag without -audit-log is a flag error, and the call is denied even
// for a read-only tool.
func TestHookAuditRequired_NeedsAuditLog(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	stdin := `{"tool_name":"Read","tool_input":{"file_path":"/tmp/x"}}`
	out, _ := runHookStr(t, stdin, "-policy", pol, "-audit-required")
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("-audit-required without -audit-log: decision %q, want deny; output=%s", d, out)
	}
}

// A broken chain is a write failure: the next allowed call is denied, and
// the reason names the log.
func TestHookAuditRequired_BrokenChainDenies(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := 0; i < 2; i++ {
		out, _ := runHookStr(t, hookBashStdin(t, "ls"), "-policy", pol, "-audit-log", auditPath, "-audit-required")
		if d := hookDecision(t, out); d != "allow" {
			t.Fatalf("call %d: decision %q, want allow; output=%s", i, d, out)
		}
	}
	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	report, err := audit.VerifyChainFromReader(f)
	f.Close()
	if err != nil || !report.Intact {
		t.Fatalf("chain after two calls: intact=%v err=%v", report != nil && report.Intact, err)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditPath, []byte(strings.Replace(string(raw), `"decision":"allowed"`, `"decision":"denied"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ := runHookStr(t, hookBashStdin(t, "ls"), "-policy", pol, "-audit-log", auditPath, "-audit-required")
	dec, reason := hookDecisionReason(t, out)
	if dec != "deny" || !strings.Contains(reason, auditPath) {
		t.Errorf("broken chain: decision %q reason %q, want deny naming %s", dec, reason, auditPath)
	}
}
