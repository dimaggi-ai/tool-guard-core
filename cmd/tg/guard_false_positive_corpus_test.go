package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGuardFalsePositiveCorpus runs testdata/guard_false_positive_corpus.json
// through tg hook with the shipped 0.9.0 baseline (the six coding_agent_*
// policies and irreversibility_floor.yaml) and the flags of a guarded Claude
// Code session: -protect-self and -fail-closed-tools. Each case names the
// decision and the text the reason must, and must not, contain. The cases
// are the reported false positives and the true positives next to them:
//
//  1. a write target built from a name the command never assigns;
//  2. the reason of a protected-path deny names the protected path and the
//     word that reaches it;
//  3. a here-document is input, and a floor reason names the rule and the
//     program, not the text of a law;
//  4. (issue 5) reading environment variables is allowed, sending them to a
//     network client is denied.
//
// {HOME} is a home directory made for the test, {POLICY} the policy
// directory -protect-self protects.
func TestGuardFalsePositiveCorpus(t *testing.T) {
	home := t.TempDir()
	policyDir := filepath.Join(t.TempDir(), "policies")
	if err := os.MkdirAll(policyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"coding_agent_context_files.yaml", "coding_agent_egress.yaml", "coding_agent_reads.yaml",
		"coding_agent_secret_commands.yaml", "coding_agent_secret_egress.yaml", "coding_agent_writes.yaml",
		"irreversibility_floor.yaml",
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "policies", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(policyDir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, name := range []string{"D", "OUT", "X", "Y"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	args := []string{"-policy-dir", policyDir, "-mode", "enforcement", "-dialect", "claude",
		"-protect-self", "-fail-closed-tools", "bash,write,edit,notebookedit"}

	raw, err := os.ReadFile(filepath.Join("testdata", "guard_false_positive_corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Issue    int      `json:"issue"`
		Command  string   `json:"command"`
		Want     string   `json:"want"`
		Cites    []string `json:"cites"`
		NotCites []string `json:"not_cites"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{}
	fill := strings.NewReplacer("{HOME}", home, "{POLICY}", policyDir)
	for _, c := range cases {
		seen[c.Issue] = true
		cmd := fill.Replace(c.Command)
		stdin, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "Bash",
			"tool_input": map[string]string{"command": cmd}, "cwd": t.TempDir(),
		})
		if err != nil {
			t.Fatal(err)
		}
		out, code := runHookStr(t, string(stdin), args...)
		if code != 0 {
			t.Errorf("issue %d %q: exit %d", c.Issue, cmd, code)
			continue
		}
		got, reason := hookDecisionReason(t, out)
		if got == "" {
			got = "allow"
		}
		if got != c.Want {
			t.Errorf("issue %d %q: got %s, want %s (%s)", c.Issue, cmd, got, c.Want, reason)
			continue
		}
		for _, w := range c.Cites {
			if w = fill.Replace(w); !strings.Contains(reason, w) {
				t.Errorf("issue %d %q: reason %q does not contain %q", c.Issue, cmd, reason, w)
			}
		}
		for _, w := range c.NotCites {
			if w = fill.Replace(w); strings.Contains(reason, w) {
				t.Errorf("issue %d %q: reason %q contains %q", c.Issue, cmd, reason, w)
			}
		}
	}
	for _, issue := range []int{1, 2, 3, 5} {
		if !seen[issue] {
			t.Errorf("the corpus has no case for issue %d", issue)
		}
	}
}
