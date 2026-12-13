package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// readPolicy returns an enforcement policy that mediates the read surface for
// one allowed root, with the requested effect.
func readPolicy(allowedRoot, effect string) string {
	return fmt.Sprintf(`policy_id: hook-read-test
name: hook-read-test
version: 1
status: approved
mode: enforcement
scope:
  tool_groups: [filesystem]
rules:
  - rule_id: reads-outside-the-checkout
    conditions:
      read_classify:
        require:
          allowed_path_prefixes: [%q]
    effect: %s
    citation: {document_id: d, excerpt: "reads outside the checkout need review"}
`, allowedRoot, effect)
}

// TestHook_ReadClassify_EscalatesAndAllows is the end-to-end pair that makes
// the claim honest: the SAME policy and tool call differ only by path, and the
// decision follows the path.
func TestHook_ReadClassify_EscalatesAndAllows(t *testing.T) {
	inside := t.TempDir()
	outside := filepath.Join(t.TempDir(), "elsewhere")

	pol := writeHookPolicy(t, readPolicy(inside, "escalate"))

	askOut, code := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Read","cwd":%q,"tool_input":{"pattern":"token","path":%q}}`, inside, outside),
		"-policy", pol, "-mode", "enforcement")
	if code != 0 {
		t.Fatalf("hook must exit 0, got %d", code)
	}
	if d, reason := hookDecisionReason(t, askOut); d != "ask" {
		t.Fatalf("a read outside the allowed root must ask, got %q (%s); output=%s", d, reason, askOut)
	}

	allowOut, _ := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Read","cwd":%q,"tool_input":{"pattern":"token","path":%q}}`, inside, inside),
		"-policy", pol, "-mode", "enforcement")
	if d := hookDecision(t, allowOut); d != "allow" {
		t.Fatalf("a read inside the allowed root must pass, got %q; output=%s", d, allowOut)
	}
}

// TestHook_ReadClassify_ScopedByGroup: `tg hook` used to put grep/glob/ls in
// the "shell" bucket, so a tool_groups:[filesystem] read policy never saw
// them. This pins the grouping for the names the major CLIs actually send.
func TestHook_ReadClassify_ScopedByGroup(t *testing.T) {
	inside := t.TempDir()
	pol := writeHookPolicy(t, readPolicy(inside, "deny"))
	for _, tool := range []string{"Grep", "Glob", "LS", "list_directory", "read_file"} {
		out, _ := runHookStr(t,
			fmt.Sprintf(`{"tool_name":%q,"cwd":%q,"tool_input":{"path":"/etc","pattern":"*"}}`, tool, inside),
			"-policy", pol, "-mode", "enforcement")
		if d, reason := hookDecisionReason(t, out); d != "deny" {
			t.Errorf("%s: a filesystem-group read must be governed by the policy, got %q (%s)", tool, d, reason)
		}
	}
}

// TestHook_ProtectReadPath_DeniesBeforePolicy: the operator read floor runs
// even when a policy would allow the call, and it is invisible unless asked
// for — the same payload without the flag is allowed by that policy.
func TestHook_ProtectReadPath_DeniesBeforePolicy(t *testing.T) {
	inside := t.TempDir()
	secrets := filepath.Join(t.TempDir(), ".ssh")
	pol := writeHookPolicy(t, readPolicy(t.TempDir(), "allow")) // allow everything inside some other root

	denyOut, _ := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Read","cwd":%q,"tool_input":{"file_path":%q}}`, inside, filepath.Join(secrets, "id_rsa")),
		"-policy", pol, "-protect-read-path", secrets)
	if d, reason := hookDecisionReason(t, denyOut); d != "deny" {
		t.Fatalf("a protected read must deny regardless of policy, got %q (%s)", d, reason)
	}
	if !strings.Contains(denyOut, "-protect-read-path") {
		t.Fatalf("the reason must name the flag, got %s", denyOut)
	}

	// Same call, flag absent: the read floor changes nothing for an install
	// that did not ask for it.
	out, _ := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Read","cwd":%q,"tool_input":{"file_path":%q}}`, inside, filepath.Join(secrets, "id_rsa")),
		"-policy", pol)
	if d := hookDecision(t, out); d == "deny" {
		t.Fatalf("without -protect-read-path the call must not be denied by the read floor: %s", out)
	}
}

// TestHook_ProtectReadPath_ShellNamesPath: a shell command that names the
// protected path is denied too, so read protection is not bypassed by asking
// for the same file through Bash.
func TestHook_ProtectReadPath_ShellNamesPath(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), ".ssh")
	pol := writeHookPolicy(t, hookAllowPolicy)
	cmd, _ := json.Marshal("cat " + filepath.Join(secrets, "id_rsa"))
	out, _ := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Bash","tool_input":{"command":%s}}`, cmd),
		"-policy", pol, "-protect-read-path", secrets)
	if d, reason := hookDecisionReason(t, out); d != "deny" {
		t.Fatalf("Bash must not read a protected path, got %q (%s)", d, reason)
	}
	// And only that: the same policy allows an unrelated command.
	out, _ = runHookStr(t, `{"tool_name":"Bash","tool_input":{"command":"ls ./safe"}}`, "-policy", pol, "-protect-read-path", secrets)
	if d := hookDecision(t, out); d == "deny" {
		t.Fatalf("an unrelated command must still pass: %s", out)
	}
}

// TestHook_ReadClassify_OnePolicyTwoDoors: the same secret is reached through
// the Read tool and through Bash. One policy stops both, which is the point of
// making the guard the policy authority instead of each CLI's own directory
// prompt — that prompt never constrained what a shell command opens.
func TestHook_ReadClassify_OnePolicyTwoDoors(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys")
	pol := writeHookPolicy(t, fmt.Sprintf(`policy_id: hook-read-deny
name: hook-read-deny
version: 1
status: approved
mode: enforcement
scope:
  tool_groups: [shell, filesystem]
rules:
  - rule_id: deny-key-reads
    conditions:
      read_classify:
        require:
          denied_path_prefixes: [%q]
    effect: deny
    citation: {document_id: d, excerpt: "keys never enter the model context"}
`, keys))

	out, _ := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Read","cwd":"/tmp","tool_input":{"file_path":%q}}`, filepath.Join(keys, "id_ed25519")),
		"-policy", pol)
	if d, reason := hookDecisionReason(t, out); d != "deny" {
		t.Fatalf("the Read door must be closed, got %q (%s)", d, reason)
	}

	cmd, _ := json.Marshal("cat " + filepath.Join(keys, "id_ed25519"))
	out, _ = runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Bash","cwd":"/tmp","tool_input":{"command":%s}}`, cmd),
		"-policy", pol)
	if d, reason := hookDecisionReason(t, out); d != "deny" {
		t.Fatalf("the Bash door must be closed by the same policy, got %q (%s)", d, reason)
	}

	cmd, _ = json.Marshal("go test ./...")
	out, _ = runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Bash","cwd":"/tmp","tool_input":{"command":%s}}`, cmd),
		"-policy", pol)
	if d := hookDecision(t, out); d == "deny" {
		t.Fatalf("an unrelated command must still run: %s", out)
	}
}

// TestHook_ReadClassify_ShellConfinement: with shell_allowed_path_prefixes, the
// door an agent falls back to — Bash grep instead of the Grep tool — is covered
// by the same rule. Without that field the Grep tool asks and the Bash search
// passes, which is the measurement that motivated the field.
func TestHook_ReadClassify_ShellConfinement(t *testing.T) {
	repo := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	pol := writeHookPolicy(t, fmt.Sprintf(`policy_id: hook-shell-confinement
name: hook-shell-confinement
version: 1
status: approved
mode: enforcement
scope:
  tool_groups: [shell, filesystem]
rules:
  - rule_id: confine-search-roots
    conditions:
      read_classify:
        require:
          allowed_path_prefixes: [%q]
          shell_allowed_path_prefixes: [%q]
    effect: escalate
    citation: {document_id: d, excerpt: "searches stay inside the authorized roots"}
`, repo, repo))

	out, _ := runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Grep","cwd":%q,"tool_input":{"pattern":"MARKER","path":%q}}`, repo, elsewhere),
		"-policy", pol)
	if d, reason := hookDecisionReason(t, out); d != "ask" {
		t.Fatalf("the Grep tool outside the roots must ask, got %q (%s)", d, reason)
	}

	// Forward slashes: bash reads an unquoted backslash as an escape.
	cmd, _ := json.Marshal("grep -rn MARKER " + filepath.ToSlash(elsewhere))
	out, _ = runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Bash","cwd":%q,"tool_input":{"command":%s}}`, repo, cmd),
		"-policy", pol)
	if d, reason := hookDecisionReason(t, out); d != "ask" {
		t.Fatalf("the Bash search outside the roots must ask under the same rule, got %q (%s)", d, reason)
	}

	cmd, _ = json.Marshal("go test ./... && git status")
	out, _ = runHookStr(t,
		fmt.Sprintf(`{"tool_name":"Bash","cwd":%q,"tool_input":{"command":%s}}`, repo, cmd),
		"-policy", pol)
	if d := hookDecision(t, out); d == "ask" || d == "deny" {
		t.Fatalf("ordinary work in the authorized root must not be interrupted: %s", out)
	}
}

// TestHook_ReadMediation_DoesNotTouchWritePolicies: adding read grouping must
// not make a write-scoped policy fire on a read (the reason the two groups are
// kept apart).
func TestHook_ReadMediation_DoesNotTouchWritePolicies(t *testing.T) {
	pol := writeHookPolicy(t, `policy_id: hook-write-only
name: hook-write-only
version: 1
status: approved
mode: enforcement
scope:
  tool_groups: [filesystem_writes]
rules:
  - rule_id: deny-any-write
    conditions:
      write_classify:
        require:
          allowed_path_prefixes: ["/never-matches-anything"]
    effect: deny
    citation: {document_id: d, excerpt: "no writes"}
`)
	out, _ := runHookStr(t, `{"tool_name":"Grep","cwd":"/tmp","tool_input":{"path":"/tmp","pattern":"x"}}`, "-policy", pol)
	if d := hookDecision(t, out); d == "deny" {
		t.Fatalf("a read must not be judged by a write-scoped policy: %s", out)
	}
}
