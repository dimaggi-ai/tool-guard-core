//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
)

// r6Writer is a stdout that the test can read while the hook still runs.
type r6Writer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *r6Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *r6Writer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// runHookWithin runs the hook and fails the test when it does not return in
// limit. A hook that does not end gives the harness no decision, and a
// harness can then run the call.
func runHookWithin(t *testing.T, limit time.Duration, stdin string, args ...string) string {
	t.Helper()
	out := &r6Writer{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runHook(args, strings.NewReader(stdin), out)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("args %q: the hook did not return in %s; output so far %q", args, limit, out.String())
	}
	return out.String()
}

// R6-hook-02: a named pipe at the audit log path held the hook without end:
// with -audit-required no decision was written at all, and without it the
// decision was written but the process did not exit. Now the log must be a
// regular file; the write fails at once, and -audit-required denies.
func TestHookAuditR6NamedPipeLogEnds(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe.jsonl")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, log, command, want string
		args                     []string
	}{
		{"pipe, -audit-required", pipe, "ls", "deny", []string{"-audit-required"}},
		{"link to a pipe, -audit-required", link, "ls", "deny", []string{"-audit-required"}},
		{"pipe, -dispatch", pipe, "gh pr list", "deny", []string{"-dispatch", "gh_read"}},
		{"pipe, best effort", pipe, "ls", "allow", nil},
		{"pipe, shadow", pipe, "ls", "allow", []string{"-mode", "shadow", "-audit-required"}},
	} {
		args := append([]string{"-policy", pol, "-audit-log", tc.log}, tc.args...)
		out := runHookWithin(t, 3*time.Second, hookBashStdin(t, tc.command), args...)
		dec, reason := hookDecisionReason(t, out)
		if dec != tc.want {
			t.Errorf("%s: decision %q, want %q; output=%s", tc.name, dec, tc.want, out)
		}
		if tc.args != nil && tc.args[0] == "-audit-required" && !strings.Contains(reason, "not a regular file") {
			t.Errorf("%s: reason %q does not say the log is not a regular file", tc.name, reason)
		}
	}
}

// A regular log, also through a symbolic link, is still written.
func TestHookAuditR6RegularLogStillWritten(t *testing.T) {
	pol := writeHookPolicy(t, hookDenyPolicy)
	dir := t.TempDir()
	file := filepath.Join(dir, "audit.jsonl")
	link := filepath.Join(dir, "link.jsonl")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, log := range []string{file, link, file} {
		out := runHookWithin(t, 5*time.Second, hookBashStdin(t, "ls"), "-policy", pol, "-audit-log", log, "-audit-required")
		if d := hookDecision(t, out); d != "allow" {
			t.Fatalf("%s: decision %q, want allow; output=%s", log, d, out)
		}
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report, err := audit.VerifyChainFromReader(f)
	if err != nil || !report.Intact || report.Records != 3 {
		t.Fatalf("chain: %+v, err %v; want 3 intact records", report, err)
	}
}

// R6-hook-03: under -audit-required (and -dispatch) the record written
// before the decision held the lock of the call gate, so the deny at the end
// of hookCallBudget could not be written while the record waited. Here the
// audit lock is held by another holder for longer than the budget.
func TestHookAuditR6SlowRecordKeepsBudget(t *testing.T) {
	old := hookCallBudget
	// The harness stops a hook after 10 s. The budget and the late wait
	// must end well before that.
	if end := old + hookLateAuditWait; end > 9500*time.Millisecond {
		t.Fatalf("the hook may run %s, past the harness's 10 s time limit less 0.5 s", end)
	}
	hookCallBudget = 300 * time.Millisecond
	defer func() { hookCallBudget = old }()
	pol := writeHookPolicy(t, hookDenyPolicy)
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	lf, err := os.OpenFile(log+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if ok, err := tryAuditFileLock(lf); !ok || err != nil {
		t.Fatalf("lock: %v %v", ok, err)
	}
	defer func() { _ = unlockAuditFile(lf) }()
	for _, tc := range []struct {
		name, command string
		args          []string
	}{
		{"-audit-required, allowed call", "ls", []string{"-audit-required"}},
		{"-audit-required, denied call", "rm -f x", []string{"-audit-required"}},
		{"-dispatch, gh read", "gh pr list", []string{"-dispatch", "gh_read"}},
	} {
		args := append([]string{"-policy", pol, "-audit-log", log}, tc.args...)
		start := time.Now()
		out := runHookWithin(t, 3*auditLockWait, hookBashStdin(t, tc.command), args...)
		dec, reason := hookDecisionReason(t, out)
		if dec != "deny" || !strings.Contains(reason, "did not end in") {
			t.Errorf("%s: decision %q reason %q, want the deny of the time limit", tc.name, dec, reason)
		}
		// The record of the deny waits for the lock only a short time past
		// the budget: a hook still running at the harness's time limit is
		// stopped, and its deny is dropped. The limit is fixed, not taken
		// from hookLateAuditWait, so that a longer wait fails here.
		if took, limit := time.Since(start), hookCallBudget+1500*time.Millisecond; took > limit {
			t.Errorf("%s: the hook took %s, want at most %s", tc.name, took, limit)
		}
	}
}
