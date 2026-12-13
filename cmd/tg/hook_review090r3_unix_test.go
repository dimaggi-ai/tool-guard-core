//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// TestR3HookGitPushWithAFifoInTheRepository (G-1): the push-branch reading
// of the shell guard opened .git/HEAD with os.ReadFile, and a FIFO there held
// the call until the 9 s limit. A FIFO, a directory or a large file in any of
// the files it reads is not waited on.
func TestR3HookGitPushWithAFifoInTheRepository(t *testing.T) {
	policy := filepath.Join("..", "..", "examples", "coding-agent-guard", "policies", "coding_agent_shell.yaml")
	setups := map[string]func(t *testing.T, dir string){
		".git/HEAD is a FIFO": func(t *testing.T, dir string) {
			mkdirR3(t, filepath.Join(dir, ".git"))
			mkfifoR3(t, filepath.Join(dir, ".git", "HEAD"))
		},
		".git is a FIFO": func(t *testing.T, dir string) {
			mkfifoR3(t, filepath.Join(dir, ".git"))
		},
		"commondir is a FIFO": func(t *testing.T, dir string) {
			mkdirR3(t, filepath.Join(dir, ".git"))
			writeR3(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/feature\n")
			mkfifoR3(t, filepath.Join(dir, ".git", "commondir"))
		},
		"config is a FIFO": func(t *testing.T, dir string) {
			mkdirR3(t, filepath.Join(dir, ".git"))
			writeR3(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/feature\n")
			mkfifoR3(t, filepath.Join(dir, ".git", "config"))
		},
		"config.worktree is a FIFO": func(t *testing.T, dir string) {
			mkdirR3(t, filepath.Join(dir, ".git"))
			writeR3(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/feature\n")
			mkfifoR3(t, filepath.Join(dir, ".git", "config.worktree"))
		},
	}
	for name, setup := range setups {
		dir := t.TempDir()
		setup(t, dir)
		stdin := `{"tool_name":"Bash","tool_input":{"command":"git push"},"cwd":` + jsonMarshalString(dir) + `}`
		start := time.Now()
		out, code := runHookStr(t, stdin, "-policy", policy, "-dialect", "claude", "-publish-scan=false")
		took := time.Since(start)
		if code != 0 {
			t.Errorf("%s: exit %d", name, code)
		}
		if strings.Contains(out, "did not end in") {
			t.Errorf("%s: denied on the time limit: %s", name, out)
		}
		if d := hookDecision(t, out); d != "ask" {
			t.Errorf("%s: decision %q, want ask (the branch is not known); output=%s", name, d, out)
		}
		if !raceEnabled && took > 3*time.Second {
			t.Errorf("%s: took %s", name, took)
		}
	}
}

func mkdirR3(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mkfifoR3(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
}

func writeR3(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// r3GrandchildScript starts `sleep 30` in the background, writes its pid to
// the file named by $1 and waits.
const r3GrandchildScript = "#!/bin/sh\nsleep 30 &\necho $! > \"$1\"\nwait\n"

// r3WaitDead reports whether pid is gone (or a zombie) within two seconds.
func r3WaitDead(pid int) bool {
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		if runtime.GOOS == "linux" {
			if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
				if f := strings.Fields(string(b)); len(f) > 2 && f[2] == "Z" {
					return true
				}
			}
		}
	}
	return false
}

func r3ReadPid(t *testing.T, path string) int {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		b, err := os.ReadFile(path)
		if err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				return pid
			}
		}
	}
	t.Fatalf("no pid in %s", path)
	return 0
}

// TestR3ReviewerTimeoutKillsItsChildren (G-3): on timeout the reviewer was
// killed and a program it started was left running.
func TestR3ReviewerTimeoutKillsItsChildren(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	script := filepath.Join(dir, "reviewer.sh")
	// The reviewer gets no arguments, so the pid file is fixed in the script.
	writeR3(t, script, strings.Replace(r3GrandchildScript, `"$1"`, `'`+pidFile+`'`, 1))
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	env := &domain.ActionEnvelope{ToolName: "bash", ToolGroup: "shell", Parameters: []byte(`{"command":"git push"}`)}
	rec := runEscalationReviewer(script, 300*time.Millisecond, 0.1, env, nil, "r")
	if rec.Status != reviewStatusTimeout {
		t.Fatalf("status %q, want timeout", rec.Status)
	}
	pid := r3ReadPid(t, pidFile)
	if !r3WaitDead(pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("the reviewer's child %d outlived the timeout", pid)
	}
}

// TestR3SupervisorTimeoutKillsTheChildsChildren (G-3): the supervised child
// is killed with the programs it started.
func TestR3SupervisorTimeoutKillsTheChildsChildren(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	script := filepath.Join(dir, "child.sh")
	writeR3(t, script, r3GrandchildScript)
	newChild := func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", script, pidFile)
	}
	var out, errOut strings.Builder
	code := superviseHook(strings.NewReader(hookBashStdin(t, "ls")), &out, &errOut, 300*time.Millisecond, newChild, "-dialect", "claude")
	if code != 0 {
		t.Errorf("exit %d", code)
	}
	if d := hookDecision(t, out.String()); d != "deny" {
		t.Errorf("decision %q, want deny", d)
	}
	pid := r3ReadPid(t, pidFile)
	if !r3WaitDead(pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("the child's child %d outlived the timeout", pid)
	}
}
