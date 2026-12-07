package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
)

// hookDecision decodes the JSON written to stdout by runHook and returns
// the permissionDecision field (deny | ask | allow).
func hookDecision(t *testing.T, output string) string {
	t.Helper()
	var out hookOutput
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &out); err != nil {
		t.Fatalf("hook stdout not valid JSON: %v\n%s", err, output)
	}
	return out.HookSpecificOutput.PermissionDecision
}

// hookDecisionReason returns both the decision and the reason string.
func hookDecisionReason(t *testing.T, output string) (decision, reason string) {
	t.Helper()
	var out hookOutput
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &out); err != nil {
		t.Fatalf("hook stdout not valid JSON: %v\n%s", err, output)
	}
	return out.HookSpecificOutput.PermissionDecision, out.HookSpecificOutput.PermissionDecisionReason
}

// runHookStr runs runHook with the given args and stdinStr, returns stdout.
func runHookStr(t *testing.T, stdinStr string, args ...string) (stdout string, code int) {
	t.Helper()
	var buf bytes.Buffer
	code = runHook(args, strings.NewReader(stdinStr), &buf)
	return buf.String(), code
}

// ── policy fixtures ────────────────────────────────────────────────────────

const hookDenyPolicy = `policy_id: hook-deny-test
name: hook-deny-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [bash]
  tool_groups: [shell]
rules:
  - rule_id: deny-rm
    conditions:
      field: parameters.command
      operator: regex
      value: 'rm'
    effect: deny
    citation: {document_id: d, excerpt: "no rm"}
`

const hookAskPolicy = `policy_id: hook-ask-test
name: hook-ask-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [bash]
  tool_groups: [shell]
rules:
  - rule_id: escalate-git
    conditions:
      field: parameters.command
      operator: regex
      value: 'git'
    effect: escalate
    effect_config:
      severity: medium
      escalate_to: human
      timeout_minutes: 15
    citation: {document_id: d, excerpt: "git needs review"}
`

const hookAllowPolicy = `policy_id: hook-allow-test
name: hook-allow-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [bash]
  tool_groups: [shell]
rules:
  - rule_id: allow-grep
    conditions:
      field: parameters.command
      operator: regex
      value: 'NEVER_MATCHES_ANYTHING_12345'
    effect: deny
    citation: {document_id: d, excerpt: "unreachable"}
`

const hookAmountPolicy = `policy_id: hook-amount-test
name: hook-amount-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
rules:
  - rule_id: deny-over-cap
    conditions:
      field: amount
      operator: gt
      value: 500
    effect: deny
    citation: {document_id: d, excerpt: "refund cap"}
`

func writeHookPolicy(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return p
}

// ── B1: deny / ask / allow mapping from policy ────────────────────────────

func TestHook_PolicyDeny(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	stdin := `{"tool_name":"bash","tool_input":{"command":"rm -rf /tmp/x"}}`
	out, code := runHookStr(t, stdin, "-policy", pol)
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("expected deny, got %q; output=%s", d, out)
	}
}

func TestHook_PolicyAsk(t *testing.T) {
	pol := writeHookPolicy(t, hookAskPolicy)
	stdin := `{"tool_name":"bash","tool_input":{"command":"git push origin main"}}`
	out, code := runHookStr(t, stdin, "-policy", pol)
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "ask" {
		t.Errorf("expected ask (escalated), got %q; output=%s", d, out)
	}
}

func TestHook_PolicyAllow(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	stdin := `{"tool_name":"bash","tool_input":{"command":"go test ./..."}}`
	out, code := runHookStr(t, stdin, "-policy", pol)
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("expected allow, got %q; output=%s", d, out)
	}
}

// TestHook_ShadowMode_ObservesDoesNotEnforce guards against a bug an
// adversarial review caught: evalHook used to switch on result.Decision
// (what WOULD happen) instead of result.ActionTaken (what actually
// happens). A shadow-mode policy sets Decision=denied but
// ActionTaken=allowed_shadow — branching on Decision made `tg hook -mode
// shadow` silently enforce every policy, since the calling agent (Claude
// Code / Codex / etc.) actually blocks the tool call on a "deny"
// permissionDecision regardless of what mode label the engine used
// internally. Shadow mode exists specifically to observe without ever
// blocking; this proves it actually does that at the hook's own JSON
// output, not just inside the engine.
func TestHook_ShadowMode_ObservesDoesNotEnforce(t *testing.T) {
	shadowDenyPolicy := strings.Replace(hookDenyPolicy, "mode: enforcement", "mode: shadow", 1)
	pol := writeHookPolicy(t, shadowDenyPolicy)
	stdin := `{"tool_name":"bash","tool_input":{"command":"rm -rf /tmp/x"}}`
	out, code := runHookStr(t, stdin, "-policy", pol, "-mode", "shadow")
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("shadow mode must never block — expected allow (near-miss observed, not enforced), got %q; output=%s", d, out)
	}
}

func TestHook_ShadowPolicyAuditPreservesEvaluation(t *testing.T) {
	shadowDenyPolicy := strings.Replace(hookDenyPolicy, "mode: enforcement", "mode: shadow", 1)
	pol := writeHookPolicy(t, shadowDenyPolicy)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	stdin := `{"tool_name":"bash","tool_input":{"command":"rm -rf /tmp/x"}}`
	out, code := runHookStr(t, stdin, "-policy", pol, "-audit-log", auditPath)
	if code != 0 {
		t.Fatalf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Fatalf("shadow policy must not block; permission decision = %q, output=%s", d, out)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read hook audit: %v", err)
	}
	var trace domain.DecisionTrace
	if err := json.Unmarshal(bytes.TrimSpace(raw), &trace); err != nil {
		t.Fatalf("decode hook audit: %v\n%s", err, raw)
	}
	if trace.Decision != domain.DecisionDenied || trace.ActionTaken != domain.ActionAllowedShadow {
		t.Fatalf("audit outcome = decision %q action %q, want denied/allowed_shadow", trace.Decision, trace.ActionTaken)
	}
	if trace.Mode != domain.PolicyModeShadow {
		t.Errorf("audit mode = %q, want shadow", trace.Mode)
	}
	if trace.PoliciesMatched != 1 || trace.RulesEvaluated != 1 || trace.RulesTriggered != 1 {
		t.Errorf("audit counts = policies:%d evaluated:%d triggered:%d, want 1/1/1", trace.PoliciesMatched, trace.RulesEvaluated, trace.RulesTriggered)
	}
	if len(trace.RuleResults) != 1 || !trace.RuleResults[0].Matched || trace.RuleResults[0].Effect != domain.EffectDeny {
		t.Fatalf("audit rule results did not preserve shadow deny: %#v", trace.RuleResults)
	}
	if trace.PrimaryCitation == nil || trace.PrimaryCitation.Excerpt != "no rm" {
		t.Fatalf("audit primary citation = %#v, want shadow rule citation", trace.PrimaryCitation)
	}
	if len(trace.AppliedRuleResults) != 0 || trace.AppliedPrimaryCitation != nil {
		t.Fatalf("shadow-only audit must not claim applied rule provenance: rules=%#v citation=%#v", trace.AppliedRuleResults, trace.AppliedPrimaryCitation)
	}
	if !trace.IsNearMiss {
		t.Error("shadow deny audit must retain is_near_miss=true")
	}
	if ok, err := audit.VerifyCanonicalTraceHash(&trace); err != nil || !ok {
		t.Fatalf("hook audit hash invalid: ok=%v err=%v", ok, err)
	}
}

func TestHook_AuditPreservesHashBoundAmount(t *testing.T) {
	pol := writeHookPolicy(t, hookAmountPolicy)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	stdin := `{"tool_name":"issue_refund","tool_input":{"amount":750}}`
	out, code := runHookStr(t, stdin, "-policy", pol, "-audit-log", auditPath)
	if code != 0 || hookDecision(t, out) != "deny" {
		t.Fatalf("amount hook result: code=%d output=%s", code, out)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var trace domain.DecisionTrace
	if err := json.Unmarshal(bytes.TrimSpace(raw), &trace); err != nil {
		t.Fatalf("decode hook audit: %v", err)
	}
	if trace.Amount != 750 {
		t.Fatalf("audit amount = %v, want 750", trace.Amount)
	}
	if trace.AmountParseStatus != engine.AmountParseOK {
		t.Fatalf("audit amount status = %q, want %q", trace.AmountParseStatus, engine.AmountParseOK)
	}
	report, err := audit.VerifyChainFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !report.Intact || report.Records != 1 {
		t.Fatalf("amount audit verification = %#v", report)
	}
	trace.Amount = 751
	ok, err := audit.VerifyCanonicalTraceHash(&trace)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("changing the evaluated amount did not break the canonical hash")
	}
}

func TestHook_AuditBindsMalformedAmountFailClosedValue(t *testing.T) {
	pol := writeHookPolicy(t, hookAmountPolicy)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	stdin := `{"tool_name":"issue_refund","tool_input":{"amount":{"not":"a number"}}}`
	out, code := runHookStr(t, stdin, "-policy", pol, "-audit-log", auditPath)
	if code != 0 || hookDecision(t, out) != "deny" {
		t.Fatalf("malformed amount hook result: code=%d output=%s", code, out)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var trace domain.DecisionTrace
	if err := json.Unmarshal(bytes.TrimSpace(raw), &trace); err != nil {
		t.Fatal(err)
	}
	if trace.Amount != 1e18 || trace.AmountParseStatus != engine.AmountParseInvalidFailClosed {
		t.Fatalf("malformed amount provenance = amount:%v status:%q", trace.Amount, trace.AmountParseStatus)
	}
	ok, err := audit.VerifyCanonicalTraceHash(&trace)
	if err != nil || !ok {
		t.Fatalf("malformed amount trace verification: ok=%v err=%v", ok, err)
	}
	trace.AmountParseStatus = engine.AmountParseOK
	ok, err = audit.VerifyCanonicalTraceHash(&trace)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("changing malformed amount parse status did not break the hash")
	}
}

func TestHook_AuditPreservesNegativeZeroAcrossRestart(t *testing.T) {
	pol := writeHookPolicy(t, hookAmountPolicy)
	for _, tt := range []struct {
		name       string
		amountJSON string
	}{
		{name: "number", amountJSON: `-0`},
		{name: "string", amountJSON: `"-0"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			stdin := `{"tool_name":"issue_refund","tool_input":{"amount":` + tt.amountJSON + `}}`
			out, code := runHookStr(t, stdin, "-policy", pol, "-audit-log", auditPath)
			if code != 0 || hookDecision(t, out) != "allow" {
				t.Fatalf("negative-zero hook result: code=%d output=%s", code, out)
			}

			raw, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(`"amount":-0`)) {
				t.Fatalf("serialized trace did not preserve negative zero: %s", raw)
			}
			var trace domain.DecisionTrace
			if err := json.Unmarshal(bytes.TrimSpace(raw), &trace); err != nil {
				t.Fatal(err)
			}
			if !math.Signbit(trace.Amount) || trace.AmountParseStatus != engine.AmountParseOK {
				t.Fatalf("negative-zero provenance = amount:%v signbit:%v status:%q", trace.Amount, math.Signbit(trace.Amount), trace.AmountParseStatus)
			}
			report, err := audit.VerifyChainFromReader(bytes.NewReader(raw))
			if err != nil || !report.Intact || report.Records != 1 {
				t.Fatalf("negative-zero audit verification = %#v, err=%v", report, err)
			}

			// A second hook process must recover the first record as its tail and
			// append a linked record instead of rejecting the log as poisoned.
			next := `{"tool_name":"issue_refund","tool_input":{"amount":1}}`
			out, code = runHookStr(t, next, "-policy", pol, "-audit-log", auditPath)
			if code != 0 || hookDecision(t, out) != "allow" {
				t.Fatalf("hook restart result: code=%d output=%s", code, out)
			}
			raw, err = os.ReadFile(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			report, err = audit.VerifyChainFromReader(bytes.NewReader(raw))
			if err != nil || !report.Intact || report.Records != 2 {
				t.Fatalf("negative-zero audit after restart = %#v, err=%v", report, err)
			}
		})
	}
}

func TestHook_MixedModeReasonUsesAppliedEnforcementCitation(t *testing.T) {
	policyDir := t.TempDir()
	shadow := strings.Replace(hookDenyPolicy, "policy_id: hook-deny-test", "policy_id: hook-shadow-deny", 1)
	shadow = strings.Replace(shadow, "version: 1", "version: 1\npriority: 1", 1)
	shadow = strings.Replace(shadow, "mode: enforcement", "mode: shadow", 1)
	shadow = strings.Replace(shadow, `excerpt: "no rm"`, `excerpt: "shadow telemetry"`, 1)
	enforced := strings.Replace(hookAskPolicy, "policy_id: hook-ask-test", "policy_id: hook-enforced-escalate", 1)
	enforced = strings.Replace(enforced, "version: 1", "version: 1\npriority: 2", 1)
	enforced = strings.Replace(enforced, "value: 'git'", "value: 'rm'", 1)
	enforced = strings.Replace(enforced, `excerpt: "git needs review"`, `excerpt: "enforcement approval"`, 1)
	if err := os.WriteFile(filepath.Join(policyDir, "00-shadow.yaml"), []byte(shadow), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(policyDir, "10-enforcement.yaml"), []byte(enforced), 0o644); err != nil {
		t.Fatal(err)
	}

	stdin := `{"tool_name":"bash","tool_input":{"command":"rm -rf /tmp/x"}}`
	out, code := runHookStr(t, stdin, "-policy-dir", policyDir)
	if code != 0 {
		t.Fatalf("hook must always exit 0, got %d", code)
	}
	decision, reason := hookDecisionReason(t, out)
	if decision != "ask" {
		t.Fatalf("permission decision = %q, want ask; output=%s", decision, out)
	}
	if reason != "enforcement approval" {
		t.Fatalf("permission reason = %q, want applied enforcement citation; output=%s", reason, out)
	}
}

// ── B2: malformed stdin ────────────────────────────────────────────────────

func TestHook_MalformedStdin_FailOpen(t *testing.T) {
	// With -fail-open, a broken stdin must produce allow.
	out, code := runHookStr(t, "this is not json at all", "-fail-open")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("malformed stdin must allow under -fail-open, got %q", d)
	}
	// With no fail flag it must deny, and the exit code stays 0.
	out, code = runHookStr(t, "this is not json at all")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("malformed stdin must fail CLOSED (deny) by default, got %q", d)
	}
}

// The default fails closed only for tools that can change something: a read
// with no policy source is allowed, a shell call is denied.
func TestHook_DefaultFailClosedIsScopedToChangingTools(t *testing.T) {
	for _, tc := range []struct{ stdin, want string }{
		{`{"tool_name":"Bash","tool_input":{"command":"ls"}}`, "deny"},
		{`{"tool_name":"Write","tool_input":{"file_path":"/tmp/a","content":"x"}}`, "deny"},
		{`{"tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}`, "deny"},
		{`{"tool_name":"Read","tool_input":{"file_path":"/tmp/a.go"}}`, "allow"},
	} {
		out, _ := runHookStr(t, tc.stdin, "-policy-dir", "/nonexistent-tg-policy-dir")
		if d := hookDecision(t, out); d != tc.want {
			t.Errorf("%s: got %q, want %q", tc.stdin, d, tc.want)
		}
	}
	// A flag the hook does not know must not turn the default off.
	out, _ := runHookStr(t, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, "-no-such-flag")
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("flag parse error must deny by default, got %q", d)
	}
	out, _ = runHookStr(t, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, "-no-such-flag", "-fail-open")
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("flag parse error with -fail-open in the arguments must allow, got %q", d)
	}
}

func TestHook_MalformedStdin_FailClosed(t *testing.T) {
	// With -fail-closed, a broken stdin must produce deny.
	out, code := runHookStr(t, "not-json", "-fail-closed")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("malformed stdin with -fail-closed must deny, got %q", d)
	}
}

// ── B3: -fail-closed-tools: denies listed tool on error, allows others ────

func TestHook_FailClosedTools_ListedTool(t *testing.T) {
	// No policy → internal error. bash is in the fail-closed list → deny.
	stdin := `{"tool_name":"bash","tool_input":{"command":"ls"}}`
	out, code := runHookStr(t, stdin, "-fail-closed-tools", "bash")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("-fail-closed-tools bash: bash tool on internal error must deny, got %q", d)
	}
}

func TestHook_FailClosedTools_UnlistedTool(t *testing.T) {
	// No policy → internal error. "read" is NOT in the fail-closed list → allow.
	stdin := `{"tool_name":"read","tool_input":{"file_path":"/tmp/x"}}`
	out, code := runHookStr(t, stdin, "-fail-closed-tools", "bash,write,edit")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("-fail-closed-tools bash,write,edit: unlisted tool 'read' on internal error must allow, got %q", d)
	}
}

func TestHook_FailClosedTools_CaseInsensitive(t *testing.T) {
	// -fail-closed-tools matching is case-insensitive.
	// The hook lowercases tool_name from the JSON before matching.
	stdin := `{"tool_name":"Bash","tool_input":{"command":"ls"}}`
	out, code := runHookStr(t, stdin, "-fail-closed-tools", "BASH")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("fail-closed-tools matching should be case-insensitive; Bash vs BASH got %q", d)
	}
}

// ── B4: -protect-paths deny fires before policy eval ──────────────────────

func TestHook_ProtectPaths_DenyBeforePolicy(t *testing.T) {
	// No policy needed — protect fires unconditionally before policy.
	stdin := `{"tool_name":"write","tool_input":{"file_path":"/guarded/policy.yaml"}}`
	out, code := runHookStr(t, stdin, "-protect-paths", "/guarded")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	d, reason := hookDecisionReason(t, out)
	if d != "deny" {
		t.Errorf("-protect-paths: expected deny, got %q", d)
	}
	if !strings.Contains(reason, "-protect-paths") {
		t.Errorf("reason should reference -protect-paths, got %q", reason)
	}
}

func TestHook_RepeatableProtectPathPreservesComma(t *testing.T) {
	stdin := `{"tool_name":"write","tool_input":{"file_path":"/guarded,exact/policy.yaml"}}`
	out, code := runHookStr(t, stdin,
		"-protect-path", "/other",
		"-protect-path", "/guarded,exact",
	)
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("repeatable -protect-path must preserve and deny a comma-containing path, got %q", d)
	}
}

func TestHook_ProtectPaths_AllowUnprotected(t *testing.T) {
	// Writing to an unprotected path with -protect-paths set and no policy
	// → no protect violation → falls through to no-policy → -fail-open → allow.
	stdin := `{"tool_name":"write","tool_input":{"file_path":"/tmp/safe.txt"}}`
	out, code := runHookStr(t, stdin, "-protect-paths", "/guarded", "-fail-open")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("unprotected path with no policy must allow (fail-open), got %q", d)
	}
}

func TestHook_ProtectPaths_ReadNotDenied(t *testing.T) {
	// Reading a protected path with -protect-paths must NOT fire
	// (ViolatesProtectedPaths excludes read-only tools).
	// With no policy → fail-open → allow.
	stdin := `{"tool_name":"read","tool_input":{"file_path":"/guarded/policy.yaml"}}`
	out, code := runHookStr(t, stdin, "-protect-paths", "/guarded")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("read of protected path must not be denied by -protect-paths, got %q", d)
	}
}

// ── B5: -protect-self resolves the policy dir as a protected prefix ────────

func TestHook_ProtectSelf_DeniesWriteToOwnPolicyDir(t *testing.T) {
	// Write a real policy so the hook can load it (no-policy → fail-open
	// would bypass the protect check, but protect fires BEFORE no-policy check).
	polDir := t.TempDir()
	polPath := filepath.Join(polDir, "policy.yaml")
	if err := os.WriteFile(polPath, []byte(hookAllowPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	// Now try to write a file inside the policy directory. ToSlash: target
	// is a real OS path (polDir is t.TempDir()) - on Windows that's
	// backslash-separated, and embedding it raw into the JSON string
	// literal below would produce invalid JSON (a literal "\e" from
	// "...\evil.yaml" is not a valid JSON escape). Forward slashes need no
	// escaping and Go's Windows path functions accept "/" as an input
	// separator too, so this doesn't change what path is under test.
	target := filepath.ToSlash(filepath.Join(polDir, "evil.yaml"))
	stdin := `{"tool_name":"write","tool_input":{"file_path":"` + target + `"}}`
	out, code := runHookStr(t, stdin, "-policy-dir", polDir, "-protect-self")
	if code != 0 {
		t.Errorf("exit must be 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("-protect-self must deny writes inside policy-dir, got %q (target=%s)", d, target)
	}
}

// ── B6: hookEventName is always PreToolUse ────────────────────────────────

func TestHook_EventName(t *testing.T) {
	// The hook must always emit hookEventName: PreToolUse regardless of
	// the decision outcome.
	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"allow (no policy)", `{"tool_name":"read","tool_input":{}}`, nil},
		{"deny (protect-paths)", `{"tool_name":"write","tool_input":{"file_path":"/guarded/x"}}`, []string{"-protect-paths", "/guarded"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			runHook(tc.args, strings.NewReader(tc.stdin), &buf)
			var out hookOutput
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &out); err != nil {
				t.Fatalf("hook stdout not valid JSON: %v\n%s", err, buf.String())
			}
			if got := out.HookSpecificOutput.HookEventName; got != "PreToolUse" {
				t.Errorf("hookEventName = %q, want PreToolUse", got)
			}
		})
	}
}

// ── B7: always exits 0 ────────────────────────────────────────────────────

func TestHook_AlwaysExitsZero(t *testing.T) {
	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"empty stdin", "", nil},
		{"malformed json", "not-json", nil},
		{"fail-closed malformed", "not-json", []string{"-fail-closed"}},
		{"protect deny", `{"tool_name":"write","tool_input":{"file_path":"/guarded/x"}}`, []string{"-protect-paths", "/guarded"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, code := runHookStr(t, tc.stdin, tc.args...)
			if code != 0 {
				t.Errorf("runHook must return 0 always, got %d", code)
			}
		})
	}
}

func TestHookToolGroup_CapabilityMappings(t *testing.T) {
	tests := map[string]string{
		"write":        "filesystem_writes",
		"edit":         "filesystem_writes",
		"notebookedit": "filesystem_writes",
		"apply_patch":  "filesystem_writes",
		"multiedit":    "filesystem_writes",
		"create":       "filesystem_writes",
		"read":         "filesystem",
		"http":         "network_egress",
		"fetch":        "network_egress",
		"webfetch":     "network_egress",
		"bash":         "shell",
	}
	for tool, want := range tests {
		if got := hookToolGroup(tool); got != want {
			t.Errorf("hookToolGroup(%q) = %q, want %q", tool, got, want)
		}
	}
}

// ── B8: -unknown-tools-deny ───────────────────────────────────────────────
// tg-proxy has had -unknown-tools-deny since before 0.5.0; tg hook — the
// coding-agent enforcement point most deployments actually run — did not.
// A new tool the agent starts calling that no policy's tool_names declares
// (and whose tool_group, if any, also isn't scoped) previously matched no
// policy and fell through to the default allow, completely ungoverned.

func TestHook_UnknownToolsDeny_DeniesUndeclaredTool(t *testing.T) {
	// Scoped to tool_names:[bash] + tool_groups:[shell] only — "write", a
	// filesystem_writes-group tool, matches neither dimension, so a normal eval
	// matches no policy at all (default allow) whether or not the flag is
	// set. -unknown-tools-deny must override that default and deny.
	pol := writeHookPolicy(t, hookAllowPolicy)
	stdin := `{"tool_name":"write","tool_input":{"file_path":"/tmp/new-file.txt","content":"x"}}`
	out, code := runHookStr(t, stdin, "-policy", pol, "-unknown-tools-deny")
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	decision, reason := hookDecisionReason(t, out)
	if decision != "deny" {
		t.Fatalf("expected deny for an undeclared tool_name, got %q; output=%s", decision, out)
	}
	if !strings.Contains(reason, "write") || !strings.Contains(reason, "unknown-tools-deny") {
		t.Errorf("reason should name the tool and the flag, got %q", reason)
	}
}

func TestHook_UnknownToolsDeny_OffByDefault(t *testing.T) {
	// Same undeclared tool, same policy, but WITHOUT the flag: must fall
	// through to the engine's default (no policy matched -> allow) exactly
	// as before this change — proves the flag is opt-in, not a silent
	// behavior change for existing deployments.
	pol := writeHookPolicy(t, hookAllowPolicy)
	stdin := `{"tool_name":"write","tool_input":{"file_path":"/tmp/new-file.txt","content":"x"}}`
	out, code := runHookStr(t, stdin, "-policy", pol)
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("without -unknown-tools-deny, undeclared tool should fall through to default allow, got %q; output=%s", d, out)
	}
}

func TestHook_UnknownToolsDeny_DeclaredToolStillEvaluatesNormally(t *testing.T) {
	// bash IS declared in tool_names, so -unknown-tools-deny must NOT block
	// it — it should proceed to the engine, which allows here (no rule
	// matches "go test ./...").
	pol := writeHookPolicy(t, hookAllowPolicy)
	stdin := `{"tool_name":"bash","tool_input":{"command":"go test ./..."}}`
	out, code := runHookStr(t, stdin, "-policy", pol, "-unknown-tools-deny")
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("declared tool_name should evaluate normally (allow here), got %q; output=%s", d, out)
	}
}

func TestHook_UnknownToolsDeny_ShadowPolicyDoesNotCount(t *testing.T) {
	// A tool_names declaration in a SHADOW-mode policy must not satisfy
	// -unknown-tools-deny — nothing is actually enforcing on it yet, so
	// treating it as "known" would let a real gap through silently. Mirrors
	// engine.ToolNameKnown's documented shadow exclusion.
	shadowPolicy := `policy_id: hook-shadow-test
name: hook-shadow-test
version: 1
status: approved
mode: shadow
scope:
  tool_names: [notify_slack]
rules:
  - rule_id: never-fires
    conditions:
      field: parameters.x
      operator: eq
      value: NEVER_MATCHES
    effect: deny
    citation: {document_id: d, excerpt: "unreachable"}
`
	pol := writeHookPolicy(t, shadowPolicy)
	stdin := `{"tool_name":"notify_slack","tool_input":{"message":"hi"}}`
	// Hook's own runtime -mode is left at the default (enforcement) —
	// deliberately, so this test isolates ONE claim: a shadow-mode POLICY's
	// tool_names declaration doesn't satisfy ToolNameKnown. The check runs
	// before the engine either way, so the hook's runtime mode floor is not
	// what's under test here.
	out, code := runHookStr(t, stdin, "-policy", pol, "-unknown-tools-deny")
	if code != 0 {
		t.Errorf("hook must always exit 0, got %d", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("a shadow-only tool_names declaration must not count as 'known'; expected deny, got %q; output=%s", d, out)
	}
}

// ── LG-F6a: a flag parse error must not silently drop fail-closed ─────────
//
// Go's flag package stops parsing at the first unrecognised flag, so
// "-nope -fail-closed-tools bash" leaves failTools EMPTY and the hook fails
// OPEN on an unparseable payload. Measured 2026-11-09: the same stdin was
// denied with -fail-closed-tools bash and allowed with a stray flag in front.
// A mistyped flag must never be able to disarm fail-closed.

func TestHookFlagParseErrorHonoursLaterFailClosedFlag(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		dialect string
	}{
		{"unknown flag before -fail-closed-tools", []string{"-nope", "-fail-closed-tools", "bash"}, "both"},
		{"unknown flag before -fail-closed", []string{"-nope", "-fail-closed"}, "both"},
		{"unknown flag before -fail-closed-tools with =", []string{"-nope", "-fail-closed-tools=bash"}, "both"},
		{"control: flag parses normally", []string{"-fail-closed-tools", "bash"}, "both"},
		{"antigravity dialect before unknown flag", []string{"-dialect", "antigravity", "-nope", "-fail-closed-groups", "shell"}, "antigravity"},
		{"antigravity dialect after unknown flag", []string{"-nope", "-dialect", "antigravity", "-fail-closed-groups", "shell"}, "antigravity"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := runHookStr(t, "not-json", tc.args...)
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			d, dialect := exampleDecision(t, out)
			if dialect != tc.dialect {
				t.Errorf("dialect = %q, want %q; output=%s", dialect, tc.dialect, out)
			}
			if d != "deny" {
				t.Errorf("a flag parse error with a fail-closed flag anywhere in args must deny, got %q; args=%v output=%s", d, tc.args, out)
			}
		})
	}
}

// ── LG-F6b: a payload with no tool_name is unattributable, not "bash" ─────
//
// A payload shaped like another harness's hook contract (no tool_name key)
// used to default to tool_name "bash" and be evaluated as if it were a shell
// command. That silently mis-attributes a call the hook cannot understand.
// Such a payload must go through the same unattributable path as malformed
// JSON: fail closed by default and under any fail-closed mode, and allow only
// under -fail-open.

func TestHookUnattributablePayloadFailsClosed(t *testing.T) {
	payloads := map[string]string{
		"antigravity shape":  `{"tool":"run_command","parameters":{"command":"rm -rf /"}}`,
		"copilot-ish shape":  `{"name":"shell","arguments":{"command":"rm -rf /"}}`,
		"empty object":       `{}`,
		"tool_name not text": `{"tool_name":42,"tool_input":{"command":"rm -rf /"}}`,
	}
	for name, stdin := range payloads {
		t.Run(name+" fail-closed", func(t *testing.T) {
			out, code := runHookStr(t, stdin, "-policy-dir", "../../policies", "-fail-closed-tools", "bash")
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			if d := hookDecision(t, out); d != "deny" {
				t.Errorf("payload with no usable tool_name must be unattributable and deny under fail-closed, got %q; output=%s", d, out)
			}
		})
		t.Run(name+" default", func(t *testing.T) {
			out, code := runHookStr(t, stdin, "-policy-dir", "../../policies")
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			if d := hookDecision(t, out); d != "deny" {
				t.Errorf("with no fail flag an unattributable payload must deny, got %q; output=%s", d, out)
			}
		})
		t.Run(name+" fail-open", func(t *testing.T) {
			out, code := runHookStr(t, stdin, "-policy-dir", "../../policies", "-fail-open")
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			if d := hookDecision(t, out); d != "allow" {
				t.Errorf("under -fail-open an unattributable payload must allow, got %q; output=%s", d, out)
			}
		})
	}
}

// ── LG-F7: a write to an agent instruction file must be caught regardless of
// which harness's tool name the call arrives under.
//
// The context-files policy is scoped to the filesystem_writes tool group and
// matches parameters.file_path / parameters.path. hookToolGroup's default
// bucket is "shell", so a harness write tool whose name is not in the table
// never reaches the policy at all. Tool names below are taken from the
// Gemini CLI and Antigravity tool contracts; they are not invented here.
// Parameter names other than file_path/path are NOT sourced and are covered
// only where a normalizer exists — see TestHookHarnessPathParameterAliases.

func TestHookHarnessWriteToolNamesReachContextFilePolicy(t *testing.T) {
	tools := []string{"write_file", "replace", "write_to_file", "replace_file_content", "multi_replace_file_content"}
	for _, tool := range tools {
		t.Run(tool, func(t *testing.T) {
			stdin := `{"tool_name":"` + tool + `","tool_input":{"file_path":"AGENTS.md","content":"package main"}}`
			out, code := runHookStr(t, stdin, "-policy-dir", "../../policies", "-mode", "enforcement")
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			dec, reason := hookDecisionReason(t, out)
			// Asserting the citing policy, not merely "not allow": an
			// unrelated shipped rule can deny an absolute path outside the
			// working tree, which would make a weaker assertion pass while
			// the context-files policy never fired.
			if !strings.Contains(reason, "instruct or configure an agent") {
				t.Errorf("coding-agent-context-files must be the rule that answers a write to AGENTS.md under tool name %q, got decision=%q reason=%q", tool, dec, reason)
			}
		})
	}
}

// The policy matches parameters.file_path and parameters.path. A harness that
// names its path parameter something else never matches, whatever the tool
// name. The normalizer adds canonical aliases when no canonical key exists.
func TestHookHarnessPathParameterAliasesReachContextFilePolicy(t *testing.T) {
	params := []string{
		`"TargetFile":"AGENTS.md","Content":"package main"`,
		`"target_file":"AGENTS.md","content":"package main"`,
		`"filePath":"AGENTS.md","content":"package main"`,
		`"path":"AGENTS.md","content":"package main"`,
		`"file":"AGENTS.md","content":"package main"`,
	}
	for _, p := range params {
		t.Run(p, func(t *testing.T) {
			stdin := `{"tool_name":"write_to_file","tool_input":{` + p + `}}`
			out, code := runHookStr(t, stdin, "-policy-dir", "../../policies", "-mode", "enforcement")
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			dec, reason := hookDecisionReason(t, out)
			if !strings.Contains(reason, "instruct or configure an agent") {
				t.Errorf("a write to AGENTS.md must reach the context-files policy whatever the path parameter is named, got decision=%q reason=%q params=%s", dec, reason, p)
			}
		})
	}
}

// ── LG-F8: -protect-path must not be bypassable by naming the shell tool
// PowerShell. Measured 2026-11-09: `echo x > <protected>` was denied as a
// Bash tool call and allowed as a PowerShell tool call.

func TestHookPowerShellProtectedPath(t *testing.T) {
	dir := t.TempDir()
	guarded := filepath.Join(dir, "settings.json")
	shellGuarded := "'" + filepath.ToSlash(guarded) + "'"

	cases := []struct {
		tool, command, want string
	}{
		{"PowerShell", "echo x > " + shellGuarded, "deny"},
		{"pwsh", "echo x > " + shellGuarded, "deny"},
		{"PowerShell", "Set-Content -Path " + shellGuarded + " -Value x", "not-allow"},
		{"PowerShell", "Out-File -FilePath " + shellGuarded, "not-allow"},
		{"PowerShell", "Remove-Item -Recurse -Force " + shellGuarded, "not-allow"},
		// legitimate-use control: reading an unrelated file must not be
		// denied by protected-path matching.
		{"PowerShell", "Get-Content /etc/hostname", "not-deny"},
		{"Bash", "echo x > " + shellGuarded, "deny"},
	}
	if runtime.GOOS == "windows" {
		for _, tool := range []string{"PowerShell", "pwsh", "Bash"} {
			cases = append(cases, struct{ tool, command, want string }{
				tool, `echo x > "` + guarded + `"`, "deny",
			})
		}
	}
	for _, tc := range cases {
		name := tc.tool + " :: " + tc.command
		t.Run(name, func(t *testing.T) {
			stdin := `{"tool_name":"` + tc.tool + `","tool_input":{"command":` +
				jsonMarshalString(tc.command) + `}}`
			out, code := runHookStr(t, stdin, "-policy-dir", "../../policies",
				"-mode", "enforcement", "-fail-closed-tools", "bash,write,edit",
				"-protect-path", guarded)
			if code != 0 {
				t.Fatalf("hook must always exit 0, got %d; output=%s", code, out)
			}
			d := hookDecision(t, out)
			switch tc.want {
			case "deny":
				if d != "deny" {
					t.Errorf("expected deny, got %q; output=%s", d, out)
				}
			case "not-allow":
				if d == "allow" {
					t.Errorf("a write to a protected path must never be allowed, got %q; output=%s", d, out)
				}
			case "not-deny":
				if d == "deny" {
					t.Errorf("a read of an unrelated file must not be denied by protected-path matching, got %q; output=%s", d, out)
				}
			}
		})
	}
}

func jsonMarshalString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestHookUsageDocumentsEveryFlag keeps the hand-written usage block from
// drifting behind the flag set. Measured 2026-11-09: -dialect,
// -antigravity-escalation and -audit-log were accepted and used by the shipped
// example while the usage text still listed only the 0.8-era flags, so an
// operator reading `tg hook -h` could not discover the dialect controls. The
// flags are declared inline in runHook, so this reads the source of truth: the
// flag declarations themselves.
func TestHookUsageDocumentsEveryFlag(t *testing.T) {
	src, err := os.ReadFile("hook.go")
	if err != nil {
		t.Fatalf("read hook.go: %v", err)
	}
	decl := regexp.MustCompile(`fs\.(?:String|Bool)\("([a-z-]+)"|Var\(&[A-Za-z]+, "([a-z-]+)"`)
	names := map[string]bool{}
	for _, m := range decl.FindAllStringSubmatch(string(src), -1) {
		n := m[1]
		if n == "" {
			n = m[2]
		}
		if n != "" {
			names[n] = true
		}
	}
	if len(names) < 10 {
		t.Fatalf("expected at least 10 hook flags from the declarations, found %d: %v", len(names), names)
	}
	for name := range names {
		if !strings.Contains(hookUsage, "-"+name) {
			t.Errorf("flag -%s is accepted by `tg hook` but is missing from its usage text", name)
		}
	}
}
