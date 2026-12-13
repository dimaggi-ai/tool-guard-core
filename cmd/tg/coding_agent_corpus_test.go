package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestCodingAgentRegressionCorpus runs testdata/coding_agent_corpus.json
// through the hook exactly as `tg protect claude` installs it: the baseline
// policy and the generated hook arguments. Each entry names the decision
// Claude Code must receive. A change that flips one of them is a behaviour
// change for every installed guard and needs a deliberate corpus edit.
func TestCodingAgentRegressionCorpus(t *testing.T) {
	// The home and the project are names only: nothing in the corpus needs
	// them to exist, and a project under the system temp directory would turn
	// every recursive delete into the allowed /tmp/<dir> case.
	//
	// On macOS /home is an automount point: every lookup under it asks
	// automountd and takes about 15 ms (measured on a Mac Studio, macOS 26),
	// and one hook call looks up a few hundred paths under the home and the
	// project. The corpus then ran 467 s and calls hit the 9 s time limit.
	// A macOS home lives under /Users, where a lookup takes microseconds.
	//
	// On Windows a path without a drive is not absolute: the harness reports
	// its working directory with a drive, so the names get the drive of the
	// system temp directory, in the forward-slash form a bash command keeps.
	home := "/home/dev"
	switch runtime.GOOS {
	case "darwin":
		home = "/Users/dev"
	case "windows":
		home = filepath.ToSlash(filepath.VolumeName(os.TempDir())) + "/home/dev"
	}
	proj := home + "/proj"
	managed := filepath.Join(t.TempDir(), "tool-guard")
	for _, d := range []string{filepath.Join(managed, "policies"), filepath.Join(managed, "audit"), filepath.Join(managed, "claude")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	policy := filepath.Join(managed, "policies", "coding-agent-baseline.yaml")
	if err := os.WriteFile(policy, []byte(codingAgentStarterPolicy(home, filepath.Dir(policy))), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(managed, "claude", "settings.json")
	p := protectPaths{
		config: config, policy: policy,
		audit:  filepath.Join(managed, "audit", "claude.jsonl"),
		backup: config + ".tool-guard.bak", state: config + ".tool-guard-state.json",
	}
	args := claudeHookArgs(p)[1:] // drop the "hook" subcommand word

	raw, err := os.ReadFile(filepath.Join("testdata", "coding_agent_corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []map[string]string
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 60 {
		t.Fatalf("corpus has %d cases, want at least 60", len(cases))
	}
	fill := strings.NewReplacer("{HOME}", home, "{PROJ}", proj)
	for _, c := range cases {
		input := map[string]any{}
		label := ""
		for k, v := range c {
			if k == "tool" || k == "want" {
				continue
			}
			input[k] = fill.Replace(v)
			if label == "" || k == "command" || k == "file_path" || k == "url" {
				label = input[k].(string)
			}
		}
		stdin, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": c["tool"], "tool_input": input, "cwd": proj,
		})
		if err != nil {
			t.Fatal(err)
		}
		out, code := runHookStr(t, string(stdin), args...)
		if code != 0 {
			t.Errorf("%s %q: exit %d", c["tool"], label, code)
			continue
		}
		got, reason := hookDecisionReason(t, out)
		if got == "" {
			got = "allow"
		}
		if got != c["want"] {
			t.Errorf("%s %q: got %s, want %s (%s)", c["tool"], label, got, c["want"], reason)
		}
	}
}
