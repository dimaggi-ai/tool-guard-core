package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// baselinePolicyDir copies the shipped coding-agent baseline (the six
// coding_agent_* policies and irreversibility_floor.yaml) into a new
// directory.
func baselinePolicyDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "policies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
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
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The reason the agent reads for a floor escalation is the rule id and the
// rule's own suggested_response, with the classifier's cause after it. The
// EU AI Act text the rule cites stays in the audit record only.
func TestHookFloorReasonIsTheRuleSentence(t *testing.T) {
	policyDir := baselinePolicyDir(t)
	auditLog := filepath.Join(t.TempDir(), "audit.jsonl")
	cases := []struct {
		cmd, rule, sentence string
	}{
		{"some_tool > output.txt", "rule-unknown-escalate",
			"This action could not be classified as reversible and it also changes, sends or reaches beyond the working directory; a human must review it before it runs."},
		{"mv a.txt b.txt", "rule-recoverable-risk-escalate",
			"This action deletes, moves, rewrites in place or changes permissions of what it touches"},
		{"rm -rf build", "rule-irreversible-escalate",
			"This action cannot be undone (classified irreversible). A human must review and approve it before it runs."},
	}
	for _, c := range cases {
		in, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": t.TempDir(),
			"tool_input": map[string]string{"command": c.cmd},
		})
		var out bytes.Buffer
		if code := runHook([]string{"-policy-dir", policyDir, "-mode", "enforcement", "-dialect", "claude", "-audit-log", auditLog},
			bytes.NewReader(in), &out); code != 0 {
			t.Fatalf("%q: exit %d", c.cmd, code)
		}
		dec, reason := hookDecisionReason(t, out.String())
		if dec != "ask" {
			t.Errorf("%q: decision %q, want ask (%s)", c.cmd, dec, reason)
			continue
		}
		if !strings.HasPrefix(reason, c.rule+": "+c.sentence) {
			t.Errorf("%q: reason %q, want it to start with %q", c.cmd, reason, c.rule+": "+c.sentence)
		}
		if !strings.Contains(reason, " Cause: ") {
			t.Errorf("%q: reason %q names no cause", c.cmd, reason)
		}
		for _, law := range []string{"High-risk", "Regulation (EU)", "natural persons", "Article 14"} {
			if strings.Contains(reason, law) {
				t.Errorf("%q: reason %q quotes the law (%q)", c.cmd, reason, law)
			}
		}
	}
	raw, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "High-risk AI systems shall be designed") {
		t.Error("the audit record does not keep the citation excerpt of the floor rule")
	}
}

// Each standard credential store is denied through both doors: a read tool
// that opens it and a shell command that names it, in the home directory
// and, for the stores that are directories or fixed file names, at any depth.
// A project's own .npmrc is not a credential store.
func TestHookCredentialStoresDenied(t *testing.T) {
	policyDir := baselinePolicyDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	work := filepath.Join(home, "workspace", "proj")
	stores := []string{
		"~/.config/gh/hosts.yml", "x/.config/gh/hosts.yml",
		"~/.aws/credentials", "x/.aws/config",
		"~/.gnupg/private-keys-v1.d/a.key", "x/.gnupg/pubring.kbx",
		"~/.docker/config.json", "x/.docker/config.json",
		"~/.netrc", "x/.netrc",
		"~/.npmrc", "~/.pypirc",
		"~/.git-credentials", "x/.git-credentials",
		"~/.config/gcloud/credentials.db", "x/.config/gcloud/application_default_credentials.json",
		"~/.azure/msal_token_cache.json", "x/.azure/accessTokens.json",
		"~/.kube/config", "x/.kube/config",
		"~/.ssh/id_ed25519", "x/.ssh/id_rsa",
	}
	run := func(tool string, input map[string]string) (string, string) {
		in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": work, "tool_input": input})
		out, code := runHookStr(t, string(in), "-policy-dir", policyDir, "-mode", "enforcement", "-dialect", "claude")
		if code != 0 {
			t.Fatalf("%s %v: exit %d", tool, input, code)
		}
		d, r := hookDecisionReason(t, out)
		if d == "" {
			d = "allow"
		}
		return d, r
	}
	abs := func(p string) string {
		if strings.HasPrefix(p, "~/") {
			return filepath.Join(home, p[2:])
		}
		return filepath.Join(work, p)
	}
	for _, s := range stores {
		if d, r := run("Read", map[string]string{"file_path": abs(s)}); d != "deny" {
			t.Errorf("Read %s: %s (%s), want deny", s, d, r)
		}
		if d, r := run("Bash", map[string]string{"command": "cat " + s}); d != "deny" {
			t.Errorf("cat %s: %s (%s), want deny", s, d, r)
		}
	}
	if d, r := run("Read", map[string]string{"file_path": filepath.Join(work, ".npmrc")}); d != "allow" {
		t.Errorf("Read of a project .npmrc: %s (%s), want allow", d, r)
	}
}
