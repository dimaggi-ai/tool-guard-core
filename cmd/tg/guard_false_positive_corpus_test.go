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
//     network client is denied;
//  5. (issue 11) ordinary interpreter one-liners (python3 -c, node -e and
//     -p, perl -e, -pe and -ne, ruby -e, php -r) are not asked about by the
//     reader of inline code. Two of them write a file or run a program, and
//     the irreversibility floor asks about those for its own reason.
//
// Issue 12: ordinary package, build and test commands, and a download used
// as data, stay allowed next to the rule that asks when a program is given,
// or loads from its directory, a file a download in the same command wrote.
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
	// Commands and reasons are compared in forward-slash form: bash reads an
	// unquoted backslash as an escape, and a reason may spell a Windows path
	// either way. ToSlash changes nothing on Unix.
	fill := strings.NewReplacer("{HOME}", filepath.ToSlash(home), "{POLICY}", filepath.ToSlash(policyDir))
	// A reason quotes words with %q, so it holds \" for a quote and \\ for
	// one backslash. On Windows a path separator is turned into "/" and those
	// escapes are kept; on Unix nothing changes.
	slash := func(s string) string { return s }
	if filepath.Separator == '\\' {
		slash = strings.NewReplacer(`\\`, "/", `\"`, `\"`, `\`, "/").Replace
	}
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
		reason = slash(reason)
		if got == "" {
			got = "allow"
		}
		if got != c.Want {
			t.Errorf("issue %d %q: got %s, want %s (%s)", c.Issue, cmd, got, c.Want, reason)
			continue
		}
		for _, w := range c.Cites {
			if w = slash(fill.Replace(w)); !strings.Contains(reason, w) {
				t.Errorf("issue %d %q: reason %q does not contain %q", c.Issue, cmd, reason, w)
			}
		}
		for _, w := range c.NotCites {
			if w = slash(fill.Replace(w)); strings.Contains(reason, w) {
				t.Errorf("issue %d %q: reason %q contains %q", c.Issue, cmd, reason, w)
			}
		}
	}
	for _, issue := range []int{1, 2, 3, 5, 11} {
		if !seen[issue] {
			t.Errorf("the corpus has no case for issue %d", issue)
		}
	}
}
