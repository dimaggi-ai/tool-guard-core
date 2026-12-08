package main

import (
	"strings"
	"testing"
)

const outOfRangePolicy = `policy_id: out-of-range
name: out-of-range
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [transfer_funds]
rules:
  - rule_id: wire
    conditions: {field: parameters.kind, operator: eq, value: wire}
    effect: deny
    citation: {document_id: d, excerpt: "no wires"}
  - rule_id: score
    conditions: {field: parameters.score, operator: gt, value: 10}
    effect: deny
    citation: {document_id: d, excerpt: "score limit"}
  - rule_id: floor
    conditions: {not: {field: parameters.trust, operator: gte, value: 10}}
    effect: deny
    citation: {document_id: d, excerpt: "trust limit"}
`

// TestHookOutOfRangeNumberKeepsParameters: a JSON number outside the float64
// range, such as 1e999, does not decode into an interface value. The hook
// used to replace the whole tool input with an empty object for it, so the
// protected-path check and every policy rule saw a call without parameters.
func TestHookOutOfRangeNumberKeepsParameters(t *testing.T) {
	pol := writeHookPolicy(t, outOfRangePolicy)
	args := []string{"-policy", pol, "-mode", "enforcement", "-dialect", "claude",
		"-protect-path", "/srv/app/guarded.json", "-protect-read-path", "/srv/app/secret.json"}
	for _, tc := range []struct{ tool, input, want string }{
		{"Write", `{"file_path":"/srv/app/guarded.json","content":"x"}`, "deny"},
		{"Edit", `{"file_path":"/srv/app/guarded.json","old_string":"a","new_string":"b"}`, "deny"},
		{"Bash", `{"command":"rm /srv/app/guarded.json"}`, "deny"},
		// Only the frozen floor denies this command.
		{"Bash", `{"command":"touch file{1..100}.txt"}`, "deny"},
		{"apply_patch", `{"command":"*** Begin Patch\n*** Add File: /srv/app/guarded.json\n+x\n*** End Patch"}`, "deny"},
		{"Read", `{"file_path":"/srv/app/secret.json"}`, "deny"},
		{"Read", `{"file_path":"/srv/app/open.json"}`, "allow"},
		{"transfer_funds", `{"trust":20,"kind":"wire"}`, "deny"},
		{"transfer_funds", `{"trust":20,"score":99}`, "deny"},
		{"transfer_funds", `{"trust":5}`, "deny"},
		{"transfer_funds", `{"trust":20,"score":5,"kind":"card"}`, "allow"},
	} {
		body := strings.TrimSuffix(tc.input, "}")
		for _, input := range []string{tc.input, body + `,"x":1e999}`, body + `,"x":{"y":[-1e999]}}`} {
			out, code := runHookStr(t, `{"tool_name":"`+tc.tool+`","cwd":"/srv/app","tool_input":`+input+`}`, args...)
			if got := hookDecision(t, out); code != 0 || got != tc.want {
				t.Errorf("%s %s: got %q (exit %d), want %q", tc.tool, input, got, code, tc.want)
			}
		}
	}
	// The out-of-range number in the field that the rule reads.
	for _, input := range []string{`{"trust":20,"score":1e999}`, `{"trust":1e999}`, `{"trust":"NaN"}`} {
		out, _ := runHookStr(t, `{"tool_name":"transfer_funds","tool_input":`+input+`}`, args...)
		if got := hookDecision(t, out); got != "deny" {
			t.Errorf("%s: got %q, want deny", input, got)
		}
	}
	agy := append(append([]string{}, args...), "-dialect", "antigravity")
	out, _ := runHookStr(t, `{"hookEventName":"PreToolUse","cwd":"/srv/app","toolCall":{"name":"write_file","args":{"Path":"/srv/app/guarded.json","Content":"x","x":1e999}}}`, agy...)
	if !strings.Contains(out, `"deny"`) {
		t.Errorf("antigravity write with 1e999: got %s, want deny", out)
	}
}
