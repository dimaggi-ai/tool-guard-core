//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// pubThreadScan is publishVerdictOf without a *testing.T, for goroutines.
func pubThreadScan(cwd, command string) (*publishScanVerdict, error) {
	b, err := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "cwd": cwd})
	if err != nil {
		return nil, err
	}
	var in hookInput
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	return attachPublishScan(hookEnvelope("bash", in, "test"), in.Cwd, true), nil
}

// pubThreadFakeGit puts a program named git first on PATH.
func pubThreadFakeGit(t *testing.T, script string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// Many scans at once in one process, some of the same repository: each
// verdict equals the verdict of the same scan run alone.
func TestPubThreadParallelScans(t *testing.T) {
	publishTestBudget(t)
	type job struct {
		dir, cmd, status, file string
	}
	var jobs []job
	for i := 0; i < 3; i++ {
		clean := publishTestRepo(t, nil)
		publishWrite(t, clean, "n.txt", "nothing\n")
		jobs = append(jobs, job{clean, "git add -A", "clean", ""}, job{clean, "git commit -a -m x", "clean", ""}, job{clean, "git push", "clean", ""})

		staged := publishTestRepo(t, nil)
		publishWrite(t, staged, fmt.Sprintf("k%d.txt", i), "token = "+publishTestKey()+"\n")
		jobs = append(jobs, job{staged, "git add -A", "found", fmt.Sprintf("k%d.txt", i)})

		pushed := publishTestRepo(t, nil)
		publishGit(t, pushed, "update-ref", "refs/remotes/origin/main", "HEAD")
		publishWrite(t, pushed, "p.txt", "token = "+publishTestKey()+"\n")
		publishGit(t, pushed, "add", "-A")
		publishGit(t, pushed, "commit", "-q", "-m", "k")
		jobs = append(jobs, job{pushed, "git push", "found", "p.txt"}, job{pushed, "gh gist create p.txt", "found", "p.txt"})
	}
	const rounds = 6
	errs := make(chan string, rounds*len(jobs))
	var wg sync.WaitGroup
	for r := 0; r < rounds; r++ {
		for _, j := range jobs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v, err := pubThreadScan(j.dir, j.cmd)
				switch {
				case err != nil:
					errs <- err.Error()
				case v == nil || v.Status != j.status:
					errs <- fmt.Sprintf("%s in %s: verdict %+v, want %s", j.cmd, j.dir, v, j.status)
				case j.file != "" && (len(v.Findings) != 1 || v.Findings[0].File != j.file):
					errs <- fmt.Sprintf("%s: findings %+v, want %s", j.cmd, v.Findings, j.file)
				}
			}()
		}
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// A file that grows while scans read it: a scan never reports clean, because
// the key is in the file the whole time.
func TestPubThreadFileChangesDuringScan(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	name := filepath.Join(dir, "grow.txt")
	if err := os.WriteFile(name, []byte("token = "+publishTestKey()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer f.Close()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = f.WriteString("more\n")
			}
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, cmd := range []string{"git add -A", "gh gist create grow.txt", "git add grow.txt"} {
				v, err := pubThreadScan(dir, cmd)
				if err != nil || v == nil || (v.Status != "found" && v.Status != "incomplete") {
					errs <- fmt.Sprintf("%s: verdict %+v, err %v: want found or incomplete", cmd, v, err)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	writer.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// When the budget ends, the scan returns at once with status incomplete and
// the programs git started are killed with it.
func TestPubThreadBudgetKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	// The pid is written to a temporary name and renamed, so a reader never
	// sees a partial file.
	pubThreadFakeGit(t, "sleep 60 &\necho $! > "+pidFile+".tmp\nmv "+pidFile+".tmp "+pidFile+"\nwait\n")
	old := publishScanBudget
	// Long enough for a loaded machine to start the fake git and write the
	// pid before the budget ends.
	publishScanBudget = 2 * time.Second
	t.Cleanup(func() { publishScanBudget = old })

	start := time.Now()
	v, err := pubThreadScan(t.TempDir(), "git add -A")
	took := time.Since(start)
	if err != nil || v == nil || v.Status != "incomplete" {
		t.Fatalf("verdict = %+v, err %v, want incomplete", v, err)
	}
	if took > publishScanBudget+5*time.Second {
		t.Errorf("the scan took %v with a budget of %v", took, publishScanBudget)
	}
	pid := 0
	for wait := time.Now().Add(5 * time.Second); pid == 0; time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil {
			pid, err = strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil {
				t.Fatalf("pid file %q: %v", b, err)
			}
		} else if time.Now().After(wait) {
			t.Skipf("the fake git did not write its pid within the budget: %v", err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("process %d, started by git, outlived the scan", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A git that prints past the output cap and keeps writing: the scan does not
// wait for the budget to end.
func TestPubThreadOutputCapDoesNotStall(t *testing.T) {
	pubThreadFakeGit(t, "head -c 9000000 /dev/zero\nsleep 60\n")
	publishTestBudget(t)
	start := time.Now()
	v, err := pubThreadScan(t.TempDir(), "git add -A")
	took := time.Since(start)
	if err != nil || v == nil || v.Status != "incomplete" || strings.Contains(v.Note, "did not end") {
		t.Fatalf("verdict = %+v, err %v, want incomplete before the budget ends", v, err)
	}
	if took > 5*time.Second {
		t.Errorf("the scan took %v: it waited on a git that had passed the output cap", took)
	}
}

// The same with the real git: a staged change over the output cap.
func TestPubThreadRealGitOutputCap(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	for i := 0; i < 6; i++ {
		publishWrite(t, dir, fmt.Sprintf("big%d.txt", i), strings.Repeat("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n", 16000))
	}
	publishWrite(t, dir, "zz.txt", "token = "+publishTestKey()+"\n")
	publishGit(t, dir, "add", "-A")
	start := time.Now()
	v, err := pubThreadScan(dir, "git commit -m x")
	took := time.Since(start)
	if err != nil || v == nil || v.Status == "clean" || v.Status == "skipped" {
		t.Fatalf("verdict = %+v, err %v, want found or incomplete", v, err)
	}
	if v.Status == "incomplete" && !strings.Contains(v.Note, "4 MiB") {
		t.Errorf("note = %q, want the 4 MiB note", v.Note)
	}
	if took > 5*time.Second {
		t.Errorf("the scan took %v", took)
	}
}

// A git that fails at once, and no git on PATH: incomplete, never clean.
func TestPubThreadGitFailsOrMissing(t *testing.T) {
	publishTestBudget(t)
	t.Run("fails", func(t *testing.T) {
		pubThreadFakeGit(t, "echo broken >&2\nexit 3\n")
		for _, cmd := range []string{"git add -A", "git commit -a -m x", "git push"} {
			if v, err := pubThreadScan(t.TempDir(), cmd); err != nil || v == nil || v.Status == "clean" || v.Status == "found" {
				t.Errorf("%s: verdict = %+v, err %v, want skipped or incomplete", cmd, v, err)
			}
		}
	})
	t.Run("missing", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		v, err := pubThreadScan(t.TempDir(), "git add -A")
		if err != nil || v == nil || v.Status != "incomplete" || !strings.Contains(v.Note, "git is not on PATH") {
			t.Errorf("verdict = %+v, err %v, want incomplete: git is not on PATH", v, err)
		}
	})
}
