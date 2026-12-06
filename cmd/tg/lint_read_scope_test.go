package main

import (
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// readScopedPolicy builds a policy whose only rule uses a read_classify leaf
// (nested in `and`, the shape the docs recommend), with the given scope and the
// given predicate kind.
func readScopedPolicy(toolNames, toolGroups []string, useDenied bool) domain.Policy {
	req := domain.ReadRequire{AllowedPathPrefixes: []string{"/home/dev/project"}}
	if useDenied {
		req = domain.ReadRequire{DeniedPathPrefixes: []string{"/home/dev/keys"}}
	}
	return domain.Policy{
		Scope: domain.PolicyScope{ToolNames: toolNames, ToolGroups: toolGroups},
		Rules: []domain.Rule{{
			RuleID: "review-reads",
			Conditions: domain.Condition{And: []domain.Condition{
				{Field: "tool_group", Operator: domain.OpEq, Value: "filesystem"},
				{ReadClassify: &domain.ReadClassify{Require: req}},
			}},
			Effect:   domain.EffectEscalate,
			Citation: domain.Citation{DocumentID: "d", Excerpt: "reads outside the checkout need review"},
		}},
	}
}

func lintHasRule(findings []LintFinding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func scopeHasShell(toolNames, toolGroups []string) bool {
	for _, g := range toolGroups {
		if g == "shell" {
			return true
		}
	}
	for _, n := range toolNames {
		if n == "bash" || n == "shell" {
			return true
		}
	}
	return false
}

// TestLint_ReadClassifyWithoutReadScope: matching is decided by scope, not by
// the condition, so a read_classify rule the scope can never reach is dead
// code, and silence here is how a deployment ends up believing its reads are
// governed. The denied form is live for a shell-admitting scope, because a
// command that names a denied path is a read of it.
func TestLint_ReadClassifyWithoutReadScope(t *testing.T) {
	scopes := []struct {
		name       string
		toolNames  []string
		toolGroups []string
	}{
		{"shell group only", nil, []string{"shell"}},
		{"shell tool names only", []string{"bash", "shell"}, nil},
		{"write tools only", []string{"write", "edit"}, []string{"filesystem_writes"}},
		{"egress only", nil, []string{"network_egress"}},
	}
	for _, tc := range scopes {
		t.Run("allow-form flags "+tc.name, func(t *testing.T) {
			findings := lintPolicy(readScopedPolicy(tc.toolNames, tc.toolGroups, false))
			if !lintHasRule(findings, "read-classify-without-read-scope") {
				t.Fatalf("expected read-classify-without-read-scope for scope %v/%v, findings=%v",
					tc.toolNames, tc.toolGroups, findings)
			}
		})
		t.Run("denied-form flags "+tc.name, func(t *testing.T) {
			findings := lintPolicy(readScopedPolicy(tc.toolNames, tc.toolGroups, true))
			shell := scopeHasShell(tc.toolNames, tc.toolGroups)
			if got := lintHasRule(findings, "read-classify-without-read-scope"); got == shell {
				t.Fatalf("denied-form in a shell-admitting scope can fire (shell=%v) but was flagged=%v: %v", shell, got, findings)
			}
		})
	}

	quiet := []struct {
		name       string
		toolNames  []string
		toolGroups []string
	}{
		{"filesystem group", nil, []string{"shell", "filesystem"}},
		{"named read tools", []string{"Read", "Grep", "Glob"}, nil},
		{"empty scope covers every tool", nil, nil},
	}
	for _, tc := range quiet {
		t.Run(tc.name, func(t *testing.T) {
			for _, useDenied := range []bool{false, true} {
				findings := lintPolicy(readScopedPolicy(tc.toolNames, tc.toolGroups, useDenied))
				if lintHasRule(findings, "read-classify-without-read-scope") {
					t.Fatalf("must not warn for scope %v/%v (denied=%v), findings=%v", tc.toolNames, tc.toolGroups, useDenied, findings)
				}
			}
		})
	}
}

// TestLint_ReadClassifyScopeCheckIgnoresOtherPolicies: a policy with no
// read_classify leaf must not be warned about one.
func TestLint_ReadClassifyScopeCheckIgnoresOtherPolicies(t *testing.T) {
	p := domain.Policy{
		Scope: domain.PolicyScope{ToolGroups: []string{"shell"}},
		Rules: []domain.Rule{{
			RuleID:     "deny-rm",
			Conditions: domain.Condition{Field: "parameters.command", Operator: domain.OpRegex, Value: `rm\s+-rf`},
			Effect:     domain.EffectDeny,
			Citation:   domain.Citation{DocumentID: "d", Excerpt: "x"},
		}},
	}
	if lintHasRule(lintPolicy(p), "read-classify-without-read-scope") {
		t.Fatal("a policy with no read_classify leaf must not be warned")
	}
}

// TestLint_ReadClassifyShellAllowedNeedsShellScope: the shell confinement
// predicate is judged only on shell calls, so a policy scoped to file reads
// alone makes it dead code.
func TestLint_ReadClassifyShellAllowedNeedsShellScope(t *testing.T) {
	leaf := domain.Condition{ReadClassify: &domain.ReadClassify{Require: domain.ReadRequire{
		ShellAllowedPathPrefixes: []string{"/home/dev/project"},
	}}}
	build := func(scope domain.PolicyScope) domain.Policy {
		return domain.Policy{
			Scope: scope,
			Rules: []domain.Rule{{
				RuleID:     "confine-shell-searches",
				Conditions: leaf,
				Effect:     domain.EffectEscalate,
				Citation:   domain.Citation{DocumentID: "d", Excerpt: "searches stay inside the roots"},
			}},
		}
	}
	dead := []domain.PolicyScope{
		{ToolGroups: []string{"filesystem"}},
		{ToolNames: []string{"Read", "Grep"}},
		{ToolGroups: []string{"network_egress"}},
	}
	for _, s := range dead {
		findings := lintPolicy(build(s))
		if !lintHasRule(findings, "read-classify-without-read-scope") {
			t.Fatalf("shell-only predicate in scope %+v is dead code and must be flagged: %v", s, findings)
		}
	}
	live := []domain.PolicyScope{
		{ToolGroups: []string{"shell"}},
		{ToolNames: []string{"bash"}},
		{ToolGroups: []string{"shell", "filesystem"}},
		{},
	}
	for _, s := range live {
		findings := lintPolicy(build(s))
		if lintHasRule(findings, "read-classify-without-read-scope") {
			t.Fatalf("shell-only predicate in scope %+v can fire and must not be flagged: %v", s, findings)
		}
	}
}
