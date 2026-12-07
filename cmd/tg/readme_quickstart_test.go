package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadmeQuickstartAuditSteps runs README quick start steps 4 and 5 with
// the payloads the README prints: two hook calls that write an audit log, then
// verify and export on that log. The steps once named a file no earlier step
// created.
func TestReadmeQuickstartAuditSteps(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(raw)
	const policyArg = "examples/coding-agent-guard/policy.yaml"
	const logArg = "/tmp/tg-quickstart.jsonl"
	for _, want := range []string{
		"./bin/tg hook -policy " + policyArg + " -audit-log " + logArg,
		"./bin/tg verify -file " + logArg,
		"./bin/tg export -file " + logArg + " --format jsonl --action denied",
	} {
		if !strings.Contains(readme, want) {
			t.Fatalf("README quick start no longer contains %q; update this test with the README", want)
		}
	}
	var payloads []string
	for _, line := range strings.Split(readme, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `echo '{"tool_name"`) {
			line = strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(line, `\`)), `'`)
			payloads = append(payloads, strings.TrimPrefix(line, `echo '`))
		}
	}
	if len(payloads) != 2 {
		t.Fatalf("README quick start has %d hook payloads, want 2", len(payloads))
	}
	log := filepath.Join(t.TempDir(), "tg-quickstart.jsonl")
	policy := filepath.Join("..", "..", filepath.FromSlash(policyArg))
	wantDecision := []string{"allow", "deny"}
	for i, payload := range payloads {
		out, code := runHookStr(t, payload, "-policy", policy, "-audit-log", log)
		if got := hookDecision(t, out); code != 0 || got != wantDecision[i] {
			t.Fatalf("payload %d %s: decision %q exit %d, want %q", i+1, payload, got, code, wantDecision[i])
		}
	}
	if code := cmdVerify([]string{"-file", log}); code != 0 {
		t.Fatalf("tg verify on the quick start log: exit %d, want 0", code)
	}
	var stdout, stderr bytes.Buffer
	if code := runExport([]string{"-file", log, "--format", "jsonl", "--action", "denied"}, &stdout, &stderr); code != 0 {
		t.Fatalf("tg export: exit %d, stderr %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"action_taken":"denied"`) {
		t.Fatalf("tg export --action denied: want one denied record, got %q", stdout.String())
	}
}
