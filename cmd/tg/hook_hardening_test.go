package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Tests for the post-review hardening of the fail-closed contract: an
// UNATTRIBUTABLE stdin error (malformed / oversized) must fail CLOSED when any
// fail-closed mode is engaged — an unparseable PreToolUse payload can't be
// proven non-destructive. Pure default still fails open.

func TestHook_MalformedStdin_FailClosedTools_Denies(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	out, code := runHookStr(t, "{ this is not json", "-policy", pol, "-fail-closed-tools", "bash,write")
	if code != 0 {
		t.Fatalf("exit=%d, want 0", code)
	}
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("malformed stdin + -fail-closed-tools should DENY (unattributable), got %q", d)
	}
}

func TestHook_MalformedStdin_GlobalFailClosed_Denies(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	out, _ := runHookStr(t, "not json at all", "-policy", pol, "-fail-closed")
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("malformed stdin + -fail-closed should DENY, got %q", d)
	}
}

func TestHook_MalformedStdin_Default_FailsClosed(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	out, _ := runHookStr(t, "}{ broken", "-policy", pol)
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("malformed stdin with no fail flag should fail CLOSED, got %q", d)
	}
	out, _ = runHookStr(t, "}{ broken", "-policy", pol, "-fail-open")
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("malformed stdin with -fail-open should allow, got %q", d)
	}
	out, _ = runHookStr(t, "}{ broken", "-policy", pol, "-mode", "shadow")
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("malformed stdin in shadow mode should allow, got %q", d)
	}
}

func TestHook_OversizedStdin_FailClosed_Denies(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	big := "{\"tool_name\":\"bash\",\"tool_input\":{\"command\":\"" + strings.Repeat("a", (1<<20)+16) + "\"}}"
	out, _ := runHookStr(t, big, "-policy", pol, "-fail-closed")
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("oversized stdin + -fail-closed should DENY, got %q", d)
	}
}

func TestHook_OversizedStdin_Default_FailsClosed(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	big := "{\"tool_name\":\"bash\",\"tool_input\":{\"command\":\"" + strings.Repeat("a", (1<<20)+16) + "\"}}"
	out, _ := runHookStr(t, big, "-policy", pol)
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("oversized stdin with no fail flag should fail CLOSED, got %q", d)
	}
	out, _ = runHookStr(t, big, "-policy", pol, "-fail-open")
	if d := hookDecision(t, out); d != "allow" {
		t.Errorf("oversized stdin with -fail-open should allow, got %q", d)
	}
}

// The hook must forward the FULL tool_input, so a protected-path write hidden
// in an array param (not the flat file_path/path) is still caught.
func TestHook_ProtectPaths_ArrayParam(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	// ToSlash: dir is a real OS temp dir (t.TempDir()) - on Windows that's
	// backslash-separated, and embedding it raw into a JSON string literal
	// below would produce invalid JSON (JSON requires "\" to be escaped as
	// "\\"; a literal "\A" from "...\AppData\..." is not a valid JSON
	// escape). Forward slashes need no escaping and Go's Windows path
	// functions accept "/" as an input separator too, so this doesn't
	// change what path is under test.
	dir := filepath.ToSlash(t.TempDir())
	in := `{"tool_name":"multiedit","tool_input":{"paths":["` + dir + `/ok.txt","` + dir + `/secret.key"]}}`
	out, _ := runHookStr(t, in, "-policy", pol, "-protect-paths", dir+"/secret.key")
	if d := hookDecision(t, out); d != "deny" {
		t.Errorf("array-of-paths write to a protected path should DENY, got %q", d)
	}
}
