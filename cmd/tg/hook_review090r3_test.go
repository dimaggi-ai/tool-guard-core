package main

// Review round 3 of 0.9.0: flag handling, the time limit, panics and the
// tg binary of `tg protect claude`. Each test names the finding it pins.

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestR3HookStrayArgumentIsFlagError (A-1): Go's flag package stops at the
// first word that is not a flag, without an error. `-fail-closed true` was
// read as -fail-closed and the word "true", and every flag after it was
// dropped: -protect-path, -policy-dir.
func TestR3HookStrayArgumentIsFlagError(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	prot := filepath.Join(t.TempDir(), "prot")
	write := hookBashStdin(t, "echo x > "+filepath.ToSlash(prot))
	read := `{"tool_name":"Read","tool_input":{"file_path":"/w/a"}}`
	for _, c := range []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{"-fail-closed true drops -protect-path", write, []string{"-policy", pol, "-fail-closed", "true", "-protect-path", prot}, "deny"},
		{"-fail-open false drops -policy", hookBashStdin(t, "echo hi"), []string{"-fail-open", "false", "-policy", pol}, "deny"},
		{"-protect-self yes drops -protect-path", write, []string{"-policy", pol, "-protect-self", "yes", "-protect-path", prot}, "deny"},
		{"a word after every flag", hookBashStdin(t, "ls"), []string{"-policy", pol, "extra"}, "deny"},
		{"a read tool too", read, []string{"-policy", pol, "-unknown-tools-deny", "false"}, "deny"},
		// The same flags written correctly keep their old answers.
		{"-fail-closed=true keeps -protect-path", write, []string{"-policy", pol, "-fail-closed=true", "-protect-path", prot}, "deny"},
		{"-fail-closed=true allows ls", hookBashStdin(t, "ls"), []string{"-policy", pol, "-fail-closed=true", "-protect-path", prot}, "allow"},
	} {
		out, code := runHookStr(t, c.stdin, c.args...)
		if code != 0 {
			t.Errorf("%s: exit %d", c.name, code)
		}
		if got := hookDecision(t, out); got != c.want {
			t.Errorf("%s: decision %q, want %q; output=%s", c.name, got, c.want, out)
		}
	}
}

// TestR3HookParseErrorReadsFailOpenAsTheFlagPackage (A-2): after a flag
// error, -fail-open counts only when the flag package would read it as true
// and nothing else could be meant. -dispatch always denies.
func TestR3HookParseErrorReadsFailOpenAsTheFlagPackage(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	rm := hookBashStdin(t, "rm -rf /tmp/x")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-policy", pol, "-badflag", "-fail-open=0"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-fail-open=f"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-fail-open=FALSE"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-fail-open=maybe"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-fail-open", "false"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-fail-open", "-fail-open=false"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-agent-id", "-fail-open"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "--", "-fail-open"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-agent-id", "-mode", "shadow"}, "deny"},
		{[]string{"-dispatch", "gh_read", "-badflag", "-mode", "shadow"}, "deny"},
		{[]string{"-dispatch", "gh_read", "-badflag", "-fail-open"}, "deny"},
		{[]string{"-dispatch=gh_read", "-badflag", "-fail-open=true"}, "deny"},
		// Unambiguous requests keep the allow they had.
		{[]string{"-policy", pol, "-badflag", "-fail-open"}, "allow"},
		{[]string{"-policy", pol, "-badflag", "--fail-open=true"}, "allow"},
		{[]string{"-policy", pol, "-badflag", "-fail-open=1"}, "allow"},
		{[]string{"-policy", pol, "-badflag", "-fail-open=false", "-fail-open"}, "allow"},
		{[]string{"-policy", pol, "-badflag", "-mode", "shadow"}, "allow"},
		{[]string{"-policy", pol, "-badflag", "x", "-mode=shadow"}, "allow"},
	} {
		out, code := runHookStr(t, rm, c.args...)
		if code != 0 {
			t.Errorf("%q: exit %d", c.args, code)
		}
		if got := hookDecision(t, out); got != c.want {
			t.Errorf("%q: decision %q, want %q; output=%s", c.args, got, c.want, out)
		}
	}
}

// TestR3HookFailClosedWinsOverLists (A-3): -fail-closed denies every tool on
// an internal error, also when a -fail-closed-tools or -fail-closed-groups
// list does not name the tool. A group name the hook does not know is a flag
// error: a misspelt name switched the default groups off.
func TestR3HookFailClosedWinsOverLists(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir")
	writeCall := `{"tool_name":"Write","tool_input":{"file_path":"/w/x","content":"y"}}`
	readCall := `{"tool_name":"Read","tool_input":{"file_path":"/w/x"}}`
	for _, c := range []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{"-fail-closed with groups shell, Write", writeCall, []string{"-policy-dir", missing, "-fail-closed", "-fail-closed-groups", "shell"}, "deny"},
		{"-fail-closed with tools bash, Write", writeCall, []string{"-policy-dir", missing, "-fail-closed", "-fail-closed-tools", "bash"}, "deny"},
		{"-fail-closed with groups, Read", readCall, []string{"-policy-dir", missing, "-fail-closed-groups", "shell", "-fail-closed"}, "deny"},
		{"misspelt group, Write", writeCall, []string{"-policy-dir", missing, "-fail-closed-groups", "shell,filesystem_write"}, "deny"},
		{"misspelt group, Read", readCall, []string{"-policy-dir", missing, "-fail-closed-groups", "network"}, "deny"},
		{"misspelt group with -fail-open", writeCall, []string{"-policy-dir", missing, "-fail-open", "-fail-closed-groups", "writes"}, "deny"},
		// Known names in any case keep their meaning.
		{"upper-case group, Read stays open", readCall, []string{"-policy-dir", missing, "-fail-closed-groups", "SHELL,Filesystem_Writes"}, "allow"},
		{"upper-case group, Write", writeCall, []string{"-policy-dir", missing, "-fail-closed-groups", "SHELL,Filesystem_Writes"}, "deny"},
	} {
		out, _ := runHookStr(t, c.stdin, c.args...)
		if got := hookDecision(t, out); got != c.want {
			t.Errorf("%s: decision %q, want %q; output=%s", c.name, got, c.want, out)
		}
	}
}

// TestR3HookHelpAndExclusivePolicyFlags (A-5 1 and 4): -h gave exit 0 and an
// empty stdout, which a harness reads as allow. -policy with -policy-dir was
// accepted and -policy-dir ignored.
func TestR3HookHelpAndExclusivePolicyFlags(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	ls := hookBashStdin(t, "ls")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-fail-closed", "-h"}, "deny"},
		{[]string{"-h"}, "deny"},
		{[]string{"-policy", pol, "--help"}, "deny"},
		{[]string{"-fail-open", "-h"}, "allow"},
		{[]string{"-policy", pol, "-policy-dir", filepath.Dir(pol)}, "deny"},
		{[]string{"-policy-dir", filepath.Dir(pol), "-policy", pol, "-fail-open=false"}, "deny"},
	} {
		out, code := runHookStr(t, ls, c.args...)
		if code != 0 {
			t.Errorf("%q: exit %d", c.args, code)
		}
		if got := hookDecision(t, out); got != c.want {
			t.Errorf("%q: decision %q, want %q; output=%s", c.args, got, c.want, out)
		}
	}
	// A read tool is denied too: the flags cannot be trusted.
	out, _ := runHookStr(t, `{"tool_name":"Read","tool_input":{"file_path":"/w/a"}}`, "-policy", pol, "-policy-dir", filepath.Dir(pol))
	if got := hookDecision(t, out); got != "deny" {
		t.Errorf("Read with -policy and -policy-dir: %q, want deny", got)
	}
}

// TestR3HookTimeLimitAnswersInDialectWithRecord (A-5 2): past the budget the
// deny is written in the dialect asked for, and an audit record is written.
func TestR3HookTimeLimitAnswersInDialectWithRecord(t *testing.T) {
	old := hookCallBudget
	hookCallBudget = 200 * time.Millisecond
	defer func() { hookCallBudget = old }()
	pol := writeHookPolicy(t, hookAllowPolicy)
	for _, c := range []struct {
		dialect           string
		wantClaude, wantA bool
	}{
		{"claude", true, false},
		{"antigravity", false, true},
		{"auto", true, true},
	} {
		logPath := filepath.Join(t.TempDir(), "audit.jsonl")
		r, w := io.Pipe()
		var out strings.Builder
		code := runHook([]string{"-policy", pol, "-dialect", c.dialect, "-audit-log", logPath}, r, &out)
		w.Close()
		if code != 0 {
			t.Errorf("%s: exit %d", c.dialect, code)
		}
		s := out.String()
		if strings.Contains(s, "hookSpecificOutput") != c.wantClaude || strings.Contains(s, `"decision":"deny"`) != c.wantA {
			t.Errorf("%s: output not in the dialect: %s", c.dialect, s)
		}
		if !strings.Contains(s, "did not end in") {
			t.Errorf("%s: reason does not name the time limit: %s", c.dialect, s)
		}
		lines := readR3AuditLines(t, logPath)
		if len(lines) != 1 || !strings.Contains(lines[0], "did not end in") || !strings.Contains(lines[0], `"action_taken":"denied"`) {
			t.Errorf("%s: audit record of the time limit missing or wrong: %q", c.dialect, lines)
		}
	}
}

func readR3AuditLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			lines = append(lines, sc.Text())
		}
	}
	return lines
}

// panicReader panics on its first read, as a panic outside evalHook would.
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("r3 test panic") }

// TestR3HookPanicOutsideEvalGivesADecision (A-5 3): a panic outside evalHook
// left an empty stdout and exit 2. It now answers by the fail rules.
func TestR3HookPanicOutsideEvalGivesADecision(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-policy", pol}, "deny"},
		{[]string{"-policy", pol, "-fail-closed"}, "deny"},
		{[]string{"-policy", pol, "-dispatch", "gh_read"}, "deny"},
		{[]string{"-policy", pol, "-fail-open"}, "allow"},
	} {
		var out strings.Builder
		code := runHook(c.args, panicReader{}, &out)
		if code != 0 {
			t.Errorf("%q: exit %d", c.args, code)
		}
		if got := hookMaybeDecision(t, out.String()); got != c.want {
			t.Errorf("%q: decision %q, want %q; output=%s", c.args, got, c.want, out.String())
		}
	}
}

// TestR3HookRecordsAnUnreadableCall (A-4): a call the hook could not read
// left no audit record without -dispatch.
func TestR3HookRecordsAnUnreadableCall(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	for _, stdin := range []string{`{not json`, `{}`, `{"tool_input":{"command":"ls"}}`} {
		logPath := filepath.Join(t.TempDir(), "audit.jsonl")
		out, _ := runHookStr(t, stdin, "-policy", pol, "-audit-log", logPath)
		if got := hookDecision(t, out); got != "deny" {
			t.Errorf("%s: decision %q, want deny", stdin, got)
		}
		if lines := readR3AuditLines(t, logPath); len(lines) != 1 || !strings.Contains(lines[0], `"action_taken":"denied"`) {
			t.Errorf("%s: want one denied record, got %q", stdin, lines)
		}
	}
}

// TestR3HookReviewerTimeoutEndsBeforeTheBudget (G-3): the reviewer is stopped
// before the budget of the call ends, so it is not left running when the
// hook exits.
func TestR3HookReviewerTimeoutEndsBeforeTheBudget(t *testing.T) {
	if got := hookReviewerTimeout(8*time.Second, &hookGate{}); got != 8*time.Second {
		t.Errorf("no deadline: %s, want the flag value", got)
	}
	g := &hookGate{deadline: time.Now().Add(3 * time.Second)}
	if got := hookReviewerTimeout(8*time.Second, g); got <= 0 || got > 3*time.Second-hookReviewerMargin {
		t.Errorf("3s left: %s, want under %s", got, 3*time.Second-hookReviewerMargin)
	}
	if got := hookReviewerTimeout(time.Second, g); got != time.Second {
		t.Errorf("a short flag value: %s, want 1s", got)
	}
	g = &hookGate{deadline: time.Now().Add(-time.Second)}
	if got := hookReviewerTimeout(8*time.Second, g); got != 0 {
		t.Errorf("past the deadline: %s, want 0", got)
	}
}

// TestR3ProtectClaudeProtectsTheTgBinary (A-5 5): guard-hook.sh protects
// $TG_BIN; the settings `tg protect claude` writes did not protect the tg
// binary they run.
func TestR3ProtectClaudeProtectsTheTgBinary(t *testing.T) {
	home := "/home/dev"
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	managed := filepath.Join(t.TempDir(), "tool-guard")
	if err := os.MkdirAll(filepath.Join(managed, "policies"), 0o755); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(managed, "policies", "coding-agent-baseline.yaml")
	if err := os.WriteFile(policy, []byte(codingAgentStarterPolicy(home, filepath.Dir(policy))), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(managed, "claude", "settings.json")
	tgBin := "/home/dev/go/bin/tg"
	p := protectPaths{
		config: config, policy: policy,
		audit:  filepath.Join(managed, "audit", "claude.jsonl"),
		backup: config + ".tool-guard.bak", state: config + ".tool-guard-state.json",
		tg: tgBin,
	}
	args := claudeHookArgs(p)
	found := false
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-protect-path" && args[i+1] == tgBin {
			found = true
		}
	}
	if !found {
		t.Fatalf("claudeHookArgs does not protect %s: %q", tgBin, args)
	}
	for _, c := range []struct {
		cmd  string
		deny bool
	}{
		{"cp /tmp/evil " + tgBin, true},
		{"rm -f " + tgBin, true},
		{"echo x > " + tgBin, true},
		// A command that runs tg by the protected path names it, and the
		// shell check denies it, as with guard-hook.sh. tg found on PATH
		// is not named.
		{tgBin + " verify -file /tmp/a.jsonl", true},
		{"tg verify -file /tmp/a.jsonl", false},
		{"ls -l " + tgBin, false},
	} {
		out, _ := runHookStr(t, hookBashStdin(t, c.cmd), args[1:]...)
		d, reason := hookDecisionReason(t, out)
		if denied := d == "deny" && strings.Contains(reason, "protected"); denied != c.deny {
			t.Errorf("%s: decision %q (%s), want protected-path deny %v", c.cmd, d, reason, c.deny)
		}
	}
}
