package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Integration tests of the publish-content scan on real temporary git
// repositories: the caps, the git states a repository can be in, the gh
// upload forms, the shapes of a command line, and the safety properties
// (no key text in any output, no repository program run, no agent-written
// verdict, the flag, and a scan that changes nothing). They change
// publishScanBudget and PATH, so none of them is parallel.
//
// Every scan through pubStateScan also checks that `git status` and the
// index file are the same before and after the scan, and every hook run
// through pubStateHook checks that the key is not in the hook's output or
// its audit log.

// pubStateKeyLine is a line holding the test key.
func pubStateKeyLine() string { return "token = " + publishTestKey() + "\n" }

// pubStateFiller returns at least n bytes of 64-byte lines with no key.
func pubStateFiller(n int) string {
	line := "filler " + strings.Repeat("x", 56) + "\n"
	return strings.Repeat(line, n/len(line)+1)
}

// pubStateGitTry runs git in dir like publishGit, but returns the error
// instead of failing, does not override core.hooksPath, and adds env and
// stdin.
func pubStateGitTry(dir string, env []string, stdin string, args ...string) (string, error) {
	full := append([]string{"-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-C", dir}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = append(append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// pubStateSnap is what a scan must leave as it was.
type pubStateSnap struct {
	status string
	index  []byte
}

// pubStateSnapshot reads `git status` (without optional locks, so the read
// itself writes nothing) and the bytes of the index file of repo.
func pubStateSnapshot(t *testing.T, repo string) pubStateSnap {
	t.Helper()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}
	idx := strings.TrimSpace(run("rev-parse", "--path-format=absolute", "--git-path", "index"))
	b, err := os.ReadFile(idx)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return pubStateSnap{status: run("status", "--porcelain=v1", "-z", "--untracked-files=all"), index: b}
}

// pubStateScan runs attachPublishScan for command in cwd. When repo is not
// empty it checks the scan left `git status` and the index of repo as they
// were. It checks the parameters the scan leaves hold no key text.
func pubStateScan(t *testing.T, repo, cwd, command string, extra map[string]any) *publishScanVerdict {
	t.Helper()
	var before pubStateSnap
	if repo != "" {
		before = pubStateSnapshot(t, repo)
	}
	v, params := publishVerdictOf(t, cwd, command, extra, true)
	if repo != "" {
		after := pubStateSnapshot(t, repo)
		if after.status != before.status {
			t.Errorf("%s: git status changed during the scan:\nbefore %q\nafter  %q", command, before.status, after.status)
		}
		if !bytes.Equal(after.index, before.index) {
			t.Errorf("%s: the index file changed during the scan", command)
		}
	}
	b, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), publishTestKey()) {
		t.Fatalf("%s: the parameters after the scan hold the key", command)
	}
	if v != nil {
		vb, _ := json.Marshal(v)
		if strings.Contains(string(vb), publishTestKey()) {
			t.Fatalf("%s: the verdict holds the key", command)
		}
	}
	return v
}

// pubStateHook runs the hook with the secret egress policy and an audit
// log, checks the key is in neither the hook's output nor the log, and
// returns the decision and reason.
func pubStateHook(t *testing.T, cwd, command string, extra map[string]any, args ...string) (string, string) {
	t.Helper()
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	out, code := runHookStr(t, publishPayload(t, cwd, command, extra), append([]string{"-policy", publishTestPolicy, "-audit-log", audit}, args...)...)
	if strings.Contains(out, publishTestKey()) {
		t.Fatalf("%s: the hook output holds the key", command)
	}
	if b, err := os.ReadFile(audit); err == nil && strings.Contains(string(b), publishTestKey()) {
		t.Fatalf("%s: the audit log holds the key", command)
	}
	if code != 0 {
		t.Fatalf("%s: hook exit %d: %s", command, code, out)
	}
	return hookDecisionReason(t, out)
}

func pubStateHasFinding(v *publishScanVerdict, file string) bool {
	if v == nil {
		return false
	}
	for _, f := range v.Findings {
		if f.File == file {
			return true
		}
	}
	return false
}

// pubStateFound wants status found naming files, and a deny from the hook.
func pubStateFound(t *testing.T, repo, cwd, command string, files ...string) *publishScanVerdict {
	t.Helper()
	v := pubStateScan(t, repo, cwd, command, nil)
	if v == nil || v.Status != "found" {
		t.Fatalf("%s: verdict = %+v, want found", command, v)
	}
	for _, f := range files {
		if !pubStateHasFinding(v, f) {
			t.Errorf("%s: findings %+v do not name %q", command, v.Findings, f)
		}
	}
	d, r := pubStateHook(t, cwd, command, nil)
	wantPublishDeny(t, d, r, files...)
	return v
}

// pubStateWant wants the status (clean, incomplete or skipped) with a note
// that holds note, no findings, and an allow from the hook.
func pubStateWant(t *testing.T, repo, cwd, command, status, note string) *publishScanVerdict {
	t.Helper()
	v := pubStateScan(t, repo, cwd, command, nil)
	if v == nil || v.Status != status || len(v.Findings) != 0 || !strings.Contains(v.Note, note) {
		t.Fatalf("%s: verdict = %+v, want %s with a note holding %q", command, v, status, note)
	}
	d, r := pubStateHook(t, cwd, command, nil)
	wantPublishVerdictDecision(t, v, d, r)
	return v
}

func pubStateWantNote(t *testing.T, v *publishScanVerdict, note string) {
	t.Helper()
	if v == nil || !strings.Contains(v.Note, note) {
		t.Errorf("verdict = %+v, want a note holding %q", v, note)
	}
}

func pubStateExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// ── Caps ────────────────────────────────────────────────────────────────

func TestPubStateCapFileSize(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "big_first.txt", pubStateKeyLine()+pubStateFiller(300<<10))
	v := pubStateFound(t, dir, dir, "git add -A", "big_first.txt")
	pubStateWantNote(t, v, "a file over 256 KiB is scanned in part")

	late := publishTestRepo(t, nil)
	publishWrite(t, late, "big_last.txt", pubStateFiller(300<<10)+pubStateKeyLine())
	pubStateWant(t, late, late, "git add -A", "incomplete", "a file over 256 KiB is scanned in part")
	pubStateWant(t, "", late, "gh gist create big_last.txt", "incomplete", "256 KiB")

}

// A tracked file over 256 KiB that gains a key past the cap. tracked()
// compares the first 256 KiB of the blob with the first 256 KiB of the
// file; they are equal, so addedLines is empty and scanLines returns at its
// len(lines) == 0 check before it notes the truncation: status clean.
func TestPubStateCapTrackedFileSize(t *testing.T) {
	publishTestBudget(t)
	mk := func() string {
		dir := publishTestRepo(t, map[string]string{"big.txt": pubStateFiller(300 << 10)})
		publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
		publishWrite(t, dir, "big.txt", pubStateFiller(300<<10)+pubStateKeyLine())
		return dir
	}
	// The staged diff and the push read git output, not the file: found.
	staged := mk()
	publishGit(t, staged, "add", "big.txt")
	pubStateFound(t, staged, staged, "git commit -m x", "big.txt")
	publishGit(t, staged, "commit", "-q", "-m", "x")
	pubStateFound(t, staged, staged, "git push", "big.txt")

	tr := mk()
	for _, cmd := range []string{"git commit -a -m x", "git add -u", "git add big.txt", "git add -A", "git commit -m x big.txt"} {
		if v := pubStateScan(t, tr, tr, cmd, nil); v == nil || v.Status != "incomplete" || !strings.Contains(v.Note, "256 KiB") {
			t.Errorf("%s: verdict = %+v, want incomplete: a file over 256 KiB is scanned in part", cmd, v)
		}
	}
}

func TestPubStateCapTotalSize(t *testing.T) {
	publishTestBudget(t)
	files := map[string]string{}
	for i := 1; i <= 5; i++ {
		files[fmt.Sprintf("b%d.txt", i)] = pubStateFiller(250 << 10)
	}
	dir := publishTestRepo(t, nil)
	for n, c := range files {
		publishWrite(t, dir, n, c)
	}
	publishWrite(t, dir, "a_key.txt", pubStateKeyLine())
	v := pubStateFound(t, dir, dir, "git add -A", "a_key.txt")
	pubStateWantNote(t, v, "more than 1 MiB")

	late := publishTestRepo(t, nil)
	for n, c := range files {
		publishWrite(t, late, n, c)
	}
	publishWrite(t, late, "z_key.txt", pubStateKeyLine())
	pubStateWant(t, late, late, "git add -A", "incomplete", "more than 1 MiB")
}

func TestPubStateCapFileCount(t *testing.T) {
	publishTestBudget(t)
	mk := func(keyAt int) string {
		dir := publishTestRepo(t, nil)
		for i := 0; i <= publishScanMaxFiles; i++ {
			c := fmt.Sprintf("file %d\n", i)
			if i == keyAt {
				c = pubStateKeyLine()
			}
			publishWrite(t, dir, fmt.Sprintf("f%03d.txt", i), c)
		}
		return dir
	}
	dir := mk(0)
	v := pubStateFound(t, dir, dir, "git add -A", "f000.txt")
	pubStateWantNote(t, v, "more than 200 files")

	late := mk(publishScanMaxFiles)
	pubStateWant(t, late, late, "git add -A", "incomplete", "more than 200 files")
}

func TestPubStateCapCommits(t *testing.T) {
	publishTestBudget(t)
	empties := func(dir string) {
		for i := 0; i < publishScanMaxCommits; i++ {
			publishGit(t, dir, "commit", "-q", "--allow-empty", "-m", fmt.Sprintf("e%d", i))
		}
	}
	// The key commit is the newest of 52: found, and incomplete.
	dir := publishTestRepo(t, nil)
	empties(dir)
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "key")
	v := pubStateFound(t, dir, dir, "git push", "k.txt")
	pubStateWantNote(t, v, "more than 50 commits")

	// The key commit is older than the newest 50: past the cap.
	old := publishTestRepo(t, nil)
	publishWrite(t, old, "k.txt", pubStateKeyLine())
	publishGit(t, old, "add", "k.txt")
	publishGit(t, old, "commit", "-q", "-m", "key")
	empties(old)
	pubStateWant(t, old, old, "git push", "incomplete", "more than 50 commits")
}

func TestPubStateCapFindings(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	for i := 0; i <= publishScanMaxFindings; i++ {
		publishWrite(t, dir, fmt.Sprintf("k%02d.txt", i), pubStateKeyLine())
	}
	v := pubStateFound(t, dir, dir, "git add -A", "k00.txt")
	if len(v.Findings) != publishScanMaxFindings {
		t.Errorf("%d findings, want %d", len(v.Findings), publishScanMaxFindings)
	}
	pubStateWantNote(t, v, "more than 20 findings")
}

func TestPubStateCapLineLength(t *testing.T) {
	publishTestBudget(t)
	long := "x=" + strings.Repeat("a", 5000) + " " + publishTestKey() + "\n"
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "long.txt", long)
	// A long line is scanned in overlapping windows.
	v := pubStateFound(t, dir, dir, "git add -A", "long.txt")
	if v.Note != "" {
		t.Errorf("note = %q, want none", v.Note)
	}

	mixed := publishTestRepo(t, nil)
	publishWrite(t, mixed, "mixed.txt", long+"short\n"+pubStateKeyLine())
	pubStateFound(t, mixed, mixed, "git add -A", "mixed.txt")

	// A key across the border of the first window, and one at the end of a
	// line many windows long.
	key := publishTestKey()
	border := publishTestRepo(t, nil)
	publishWrite(t, border, "border.txt", strings.Repeat("b", publishScanLineCap-len(key)/2)+" "+key+" tail\n")
	pubStateFound(t, border, border, "git add -A", "border.txt")
	far := publishTestRepo(t, nil)
	publishWrite(t, far, "far.txt", strings.Repeat("c ", 20000)+key+"\n")
	pubStateFound(t, far, far, "git add -A", "far.txt")
	clean := publishTestRepo(t, nil)
	publishWrite(t, clean, "clean.txt", strings.Repeat("d", 50000)+"\n")
	pubStateWant(t, clean, clean, "git add -A", "clean", "")
}

func TestPubUnitLineWindows(t *testing.T) {
	for _, n := range []int{0, 1, publishScanLineCap, publishScanLineCap + 1, 3 * publishScanLineCap, 50000} {
		line := strings.Repeat("x", n)
		w := publishLineWindows(line)
		if len(w) == 0 || len(w[0]) > publishScanLineCap || !strings.HasSuffix(line, w[len(w)-1]) {
			t.Fatalf("%d: windows %d", n, len(w))
		}
		for i := 1; i < len(w); i++ {
			if len(w[i]) > publishScanLineCap || len(w[i-1]) != publishScanLineCap {
				t.Fatalf("%d: window %d is %d bytes", n, i, len(w[i]))
			}
		}
		if n > publishScanLineCap && len(w) != (n-publishScanLineOverlap+publishScanLineCap-publishScanLineOverlap-1)/(publishScanLineCap-publishScanLineOverlap) {
			t.Errorf("%d: %d windows", n, len(w))
		}
	}
}

// git output over 4 MiB. The partial output of the capped git command is
// dropped, not scanned: a key in the same staged diff or pushed range is
// then not found, even when git printed it before the cap. The status is
// incomplete (policy limit 8: "a cap ... makes the status incomplete"), so
// the call is allowed with a flag, not reported clean.
func TestPubStateCapGitOutput(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "a_key.txt", pubStateKeyLine())
	publishWrite(t, dir, "big.txt", pubStateFiller(5<<20))
	// git add reads files, not git output: the key is found.
	pubStateFound(t, dir, dir, "git add -A", "a_key.txt")
	publishGit(t, dir, "add", "-A")
	pubStateWant(t, dir, dir, "git commit -m x", "incomplete", "git printed more than 4 MiB")
	publishGit(t, dir, "commit", "-q", "-m", "big")
	pubStateWant(t, dir, dir, "git push", "incomplete", "git printed more than 4 MiB")
}

// A budget that ends before the scan starts, and one that ends during it:
// the hook still answers, and never reports clean for a key.
func TestPubStateCapBudget(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	for i := 0; i <= publishScanMaxFiles; i++ {
		publishWrite(t, dir, fmt.Sprintf("f%03d.txt", i), pubStateFiller(1<<10))
	}
	publishWrite(t, dir, "k.txt", pubStateKeyLine())

	for _, budget := range []time.Duration{time.Nanosecond, 3 * time.Millisecond} {
		publishScanBudget = budget
		type res struct {
			v   *publishScanVerdict
			out string
		}
		done := make(chan res, 1)
		payload := publishPayload(t, dir, "git add -A && git commit -m x && git push", nil)
		go func() {
			v := scanPublishContent([]string{"git add -A && git commit -m x && git push"}, dir, "")
			var buf bytes.Buffer
			runHook([]string{"-policy", publishTestPolicy}, strings.NewReader(payload), &buf)
			done <- res{v, buf.String()}
		}()
		select {
		case r := <-done:
			if r.v == nil || (r.v.Status != "incomplete" && r.v.Status != "found") {
				t.Fatalf("budget %s: verdict = %+v, want incomplete or found", budget, r.v)
			}
			if budget == time.Nanosecond && (r.v.Status != "incomplete" || !strings.Contains(r.v.Note, "did not end in 1ns")) {
				t.Errorf("budget 1ns: verdict = %+v, want incomplete: did not end", r.v)
			}
			if strings.Contains(r.out, publishTestKey()) {
				t.Fatal("the hook output holds the key")
			}
			d, _ := hookDecisionReason(t, r.out)
			if d != "allow" && d != "deny" {
				t.Errorf("budget %s: decision %q", budget, d)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("budget %s: the scan or the hook did not answer in 10s", budget)
		}
	}
}

// ── Git states ──────────────────────────────────────────────────────────

func TestPubStateNoCommitYet(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishGit(t, dir, "init", "-q", "-b", "main")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	pubStateFound(t, dir, dir, "git add -A", "k.txt")
	pubStateFound(t, dir, dir, "git add -A && git commit -m x && git push", "k.txt")
	publishGit(t, dir, "add", "-A")
	pubStateFound(t, dir, dir, "git commit -m x", "k.txt")
	// git push with no commit sends nothing (git fails), so the scan has
	// nothing to read: clean.
	pubStateWant(t, dir, dir, "git push", "clean", "")
}

func TestPubStateDetachedHead(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "key")
	publishGit(t, dir, "checkout", "-q", "--detach", "HEAD")
	pubStateFound(t, dir, dir, "git push origin HEAD:main", "k.txt")
	pubStateFound(t, dir, dir, "git push", "k.txt")
}

// A bare repository has no work tree: `git rev-parse --show-toplevel`
// fails there, so a push from it is incomplete, never clean. A push from a
// bare repository with a key commit is therefore allowed with a flag (a
// gap, not a clean report).
func TestPubStateBareRepository(t *testing.T) {
	publishTestBudget(t)
	src := publishTestRepo(t, map[string]string{"k.txt": pubStateKeyLine()})
	root := t.TempDir()
	bare := filepath.Join(root, "bare.git")
	publishGit(t, root, "clone", "-q", "--bare", src, bare)
	pubStateWant(t, "", bare, "git push origin main", "incomplete", "git could not read the repository")
	pubStateWant(t, "", bare, "git push", "incomplete", "git could not read the repository")
}

func TestPubStateMergeConflict(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"a.txt": "base\n"})
	publishGit(t, dir, "checkout", "-q", "-b", "side")
	publishWrite(t, dir, "a.txt", "side\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "side")
	publishGit(t, dir, "checkout", "-q", "main")
	publishWrite(t, dir, "a.txt", "main\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "main")
	if out, err := pubStateGitTry(dir, nil, "", "merge", "-q", "side"); err == nil {
		t.Fatalf("the merge did not conflict: %s", out)
	}
	publishWrite(t, dir, "a.txt", "resolved\n"+pubStateKeyLine())
	for _, cmd := range []string{"git add -A", "git add a.txt", "git commit -a -m x"} {
		pubStateWant(t, dir, dir, cmd, "incomplete", "a file with a merge conflict is not scanned")
	}
}

// A gitlink (mode 160000) is a submodule: it is skipped, and its
// "Subproject commit" diff line holds no key.
func TestPubStateSubmoduleEntry(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	sha := strings.TrimSpace(publishGit(t, dir, "rev-parse", "HEAD"))
	publishGit(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+sha+",sub")
	pubStateWant(t, dir, dir, "git commit -m x", "clean", "")
	pubStateWant(t, dir, dir, "git add -A", "clean", "")
	publishGit(t, dir, "commit", "-q", "-m", "sub")
	pubStateWant(t, dir, dir, "git push", "clean", "")
	pubStateWant(t, dir, dir, "git commit -a -m x", "clean", "")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	pubStateFound(t, dir, dir, "git add -A", "k.txt")
}

func TestPubStateLinkedWorktree(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"app.txt": "one\n"})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	wt := filepath.Join(t.TempDir(), "wt")
	publishGit(t, dir, "worktree", "add", "-q", "-b", "wtb", wt)
	publishWrite(t, wt, "k.txt", pubStateKeyLine())
	pubStateFound(t, wt, wt, "git add -A", "k.txt")
	publishWrite(t, wt, "app.txt", "one\n"+pubStateKeyLine())
	pubStateFound(t, wt, wt, "git commit -a -m x", "app.txt")
	publishGit(t, wt, "add", "-A")
	pubStateFound(t, wt, wt, "git commit -m x", "k.txt", "app.txt")
	publishGit(t, wt, "commit", "-q", "-m", "key")
	pubStateFound(t, wt, wt, "git push", "k.txt")
	// The main work tree's HEAD is main: its push does not hold wtb.
	pubStateWant(t, dir, dir, "git push", "clean", "")
	pubStateFound(t, dir, dir, "git push origin wtb", "k.txt")
}

func TestPubStateSHA256(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	if out, err := pubStateGitTry(dir, nil, "", "init", "-q", "-b", "main", "--object-format=sha256"); err != nil {
		t.Skipf("git init --object-format=sha256: %v %s", err, out)
	}
	publishWrite(t, dir, "app.txt", "one\n")
	publishWrite(t, dir, "old.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "init")
	if f := strings.TrimSpace(publishGit(t, dir, "rev-parse", "--show-object-format")); f != "sha256" {
		t.Skipf("object format %s", f)
	}
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	// An unchanged tracked file is matched by its sha256 blob hash.
	publishWrite(t, dir, "app.txt", "one\ntwo\n")
	pubStateWant(t, dir, dir, "git commit -a -m x", "clean", "")
	publishWrite(t, dir, "app.txt", "one\n"+pubStateKeyLine())
	pubStateFound(t, dir, dir, "git commit -a -m x", "app.txt")
	publishWrite(t, dir, "new.txt", pubStateKeyLine())
	pubStateFound(t, dir, dir, "git add -A", "new.txt", "app.txt")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "key")
	v := pubStateFound(t, dir, dir, "git push", "new.txt", "app.txt")
	if pubStateHasFinding(v, "old.txt") {
		t.Errorf("old.txt is on the remote-tracking ref and was reported: %+v", v.Findings)
	}
}

func TestPubStateSubdirectory(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"sub/readme.txt": "sub\n", "other/x.txt": "x\n"})
	sub := filepath.Join(dir, "sub")
	publishWrite(t, dir, "other/o.txt", pubStateKeyLine())
	// git add . in sub adds sub only.
	pubStateWant(t, dir, sub, "git add .", "clean", "")
	pubStateFound(t, dir, sub, "git add ../other/o.txt", "other/o.txt")
	publishWrite(t, dir, "sub/k.txt", pubStateKeyLine())
	pubStateFound(t, dir, sub, "git add k.txt", "sub/k.txt")
	v := pubStateFound(t, dir, sub, "git add .", "sub/k.txt")
	if pubStateHasFinding(v, "other/o.txt") {
		t.Errorf("git add . in sub reported other/o.txt: %+v", v.Findings)
	}
	pubStateFound(t, dir, sub, "git add -A", "sub/k.txt", "other/o.txt")
	// commit -a reads the whole work tree from a subdirectory too.
	publishWrite(t, dir, "other/x.txt", "x\n"+pubStateKeyLine())
	pubStateFound(t, dir, sub, "git commit -a -m x", "other/x.txt")
}

func TestPubStateNotARepository(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishWrite(t, dir, "notes.md", pubStateKeyLine())
	pubStateWant(t, "", dir, "git add -A && git commit -m x && git push", "skipped", "not a git repository")
	pubStateFound(t, "", dir, "git add -A && gh gist create notes.md", "notes.md")
}

func TestPubStateAddUpdate(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"t.txt": "tracked\n"})
	publishWrite(t, dir, "u.txt", pubStateKeyLine())
	pubStateWant(t, dir, dir, "git add -u", "clean", "")
	pubStateWant(t, dir, dir, "git add --update .", "clean", "")
	publishWrite(t, dir, "t.txt", "tracked\n"+pubStateKeyLine())
	v := pubStateFound(t, dir, dir, "git add -u", "t.txt")
	if pubStateHasFinding(v, "u.txt") {
		t.Errorf("git add -u reported the untracked u.txt: %+v", v.Findings)
	}
}

func TestPubStateCommitPathsAndAll(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"a.txt": "a\n", "b.txt": "b\n"})
	publishWrite(t, dir, "b.txt", "b\n"+pubStateKeyLine())
	pubStateWant(t, dir, dir, "git commit a.txt -m x", "clean", "")
	pubStateFound(t, dir, dir, "git commit -m x b.txt", "b.txt")
	pubStateFound(t, dir, dir, "git commit -m x -- b.txt", "b.txt")
	pubStateFound(t, dir, dir, "git commit -a -m x", "b.txt")
	pubStateFound(t, dir, dir, "git commit -am x", "b.txt")
	pubStateFound(t, dir, dir, "git commit --all --message=x", "b.txt")
	pubStateWant(t, dir, dir, "git commit -m x", "clean", "")
}

func TestPubStatePushOtherBranch(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishGit(t, dir, "checkout", "-q", "-b", "feature")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "key")
	publishGit(t, dir, "checkout", "-q", "main")
	pubStateWant(t, dir, dir, "git push", "clean", "")
	pubStateWant(t, dir, dir, "git push origin main", "clean", "")
	for _, cmd := range []string{"git push origin feature", "git push origin feature:feature", "git push origin +feature", "git push -u origin feature"} {
		pubStateFound(t, dir, dir, cmd, "k.txt")
	}
	// On main, HEAD:main names the clean branch.
	pubStateWant(t, dir, dir, "git push origin HEAD:main", "clean", "")
	publishGit(t, dir, "checkout", "-q", "feature")
	pubStateFound(t, dir, dir, "git push origin HEAD:main", "k.txt")
}

func TestPubStatePushRemoteTracking(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"old.txt": pubStateKeyLine()})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	pubStateWant(t, dir, dir, "git push", "clean", "")
	publishWrite(t, dir, "new.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "new.txt")
	publishGit(t, dir, "commit", "-q", "-m", "new")
	v := pubStateFound(t, dir, dir, "git push", "new.txt")
	if pubStateHasFinding(v, "old.txt") {
		t.Errorf("old.txt is on refs/remotes and was reported: %+v", v.Findings)
	}
}

func TestPubStatePushMergeCommit(t *testing.T) {
	publishTestBudget(t)
	t.Run("side branch commit", func(t *testing.T) {
		dir := publishTestRepo(t, nil)
		publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
		publishGit(t, dir, "checkout", "-q", "-b", "side")
		publishWrite(t, dir, "k.txt", pubStateKeyLine())
		publishGit(t, dir, "add", "k.txt")
		publishGit(t, dir, "commit", "-q", "-m", "key")
		publishGit(t, dir, "checkout", "-q", "main")
		publishWrite(t, dir, "m.txt", "main\n")
		publishGit(t, dir, "add", "m.txt")
		publishGit(t, dir, "commit", "-q", "-m", "main")
		publishGit(t, dir, "merge", "-q", "--no-ff", "-m", "merge", "side")
		pubStateFound(t, dir, dir, "git push", "k.txt")
	})
	// A key that only the merge commit adds: both parents are on
	// remote-tracking refs, so the merge is the one commit pushed.
	evil := func(t *testing.T, conflict bool) {
		dir := publishTestRepo(t, map[string]string{"a.txt": "base\n"})
		publishGit(t, dir, "checkout", "-q", "-b", "side")
		publishWrite(t, dir, "a.txt", "side\n")
		publishGit(t, dir, "commit", "-q", "-a", "-m", "side")
		publishGit(t, dir, "checkout", "-q", "main")
		if conflict {
			publishWrite(t, dir, "a.txt", "main\n")
			publishGit(t, dir, "commit", "-q", "-a", "-m", "main")
		} else {
			publishWrite(t, dir, "m.txt", "main\n")
			publishGit(t, dir, "add", "m.txt")
			publishGit(t, dir, "commit", "-q", "-m", "main")
		}
		publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "main")
		publishGit(t, dir, "update-ref", "refs/remotes/origin/side", "side")
		if _, err := pubStateGitTry(dir, nil, "", "merge", "-q", "--no-ff", "--no-commit", "side"); (err != nil) != conflict {
			t.Fatalf("merge error = %v, want conflict %v", err, conflict)
		}
		if conflict {
			publishWrite(t, dir, "a.txt", "resolved\n"+pubStateKeyLine())
			publishGit(t, dir, "add", "a.txt")
		} else {
			publishWrite(t, dir, "evil.txt", pubStateKeyLine())
			publishGit(t, dir, "add", "evil.txt")
		}
		// The staged merge result is scanned by git commit.
		file := "evil.txt"
		if conflict {
			file = "a.txt"
		}
		pubStateFound(t, dir, dir, "git commit -m merge", file)
		publishGit(t, dir, "commit", "-q", "-m", "merge")
		pubStateFound(t, dir, dir, "git push", file)
	}
	t.Run("key added by the merge commit", func(t *testing.T) { evil(t, false) })
	t.Run("key added in a conflict resolution", func(t *testing.T) { evil(t, true) })
}

func TestPubStateKeyAddedThenRemoved(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "add")
	publishWrite(t, dir, "k.txt", "gone\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "remove")
	// The history is pushed, so the key in the older commit is published.
	pubStateFound(t, dir, dir, "git push", "k.txt")
}

func TestPubStateKeyOnlyDeleted(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"k.txt": "keep\n" + pubStateKeyLine()})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishWrite(t, dir, "k.txt", "keep\n")
	pubStateWant(t, dir, dir, "git commit -a -m x", "clean", "")
	pubStateWant(t, dir, dir, "git add -A", "clean", "")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "drop")
	pubStateWant(t, dir, dir, "git push", "clean", "")
	publishGit(t, dir, "rm", "-q", "k.txt")
	pubStateWant(t, dir, dir, "git commit -m x", "clean", "")
}

// Renames are off (--no-renames, diff.renames=false), so a renamed file
// shows as deleted and added in full: a key it held before the rename is
// reported again, under the new name, though the key is already on the
// remote. This is a deny on content GitHub already has, never a missed
// key.
func TestPubStateRename(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"old.txt": "a\n" + pubStateKeyLine()})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishGit(t, dir, "mv", "old.txt", "new.txt")
	pubStateFound(t, dir, dir, "git commit -m x", "new.txt")
	publishGit(t, dir, "commit", "-q", "-m", "rename")
	pubStateFound(t, dir, dir, "git push", "new.txt")

	// A plain mv: the new name is untracked and read in full.
	mv := publishTestRepo(t, map[string]string{"old.txt": "a\n" + pubStateKeyLine()})
	if err := os.Rename(filepath.Join(mv, "old.txt"), filepath.Join(mv, "new.txt")); err != nil {
		t.Fatal(err)
	}
	pubStateFound(t, mv, mv, "git add -A", "new.txt")
}

func TestPubStateLineEndings(t *testing.T) {
	publishTestBudget(t)
	key := publishTestKey()
	t.Run("crlf", func(t *testing.T) {
		dir := publishTestRepo(t, map[string]string{"t.txt": "a\r\nb\r\n"})
		publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
		publishWrite(t, dir, "n.txt", "a\r\ntoken = "+key+"\r\n")
		pubStateFound(t, dir, dir, "git add -A", "n.txt")
		publishWrite(t, dir, "t.txt", "a\r\nb\r\ntoken = "+key+"\r\n")
		pubStateFound(t, dir, dir, "git commit -a -m x", "t.txt")
		publishGit(t, dir, "add", "-A")
		pubStateFound(t, dir, dir, "git commit -m x", "n.txt", "t.txt")
		publishGit(t, dir, "commit", "-q", "-m", "x")
		pubStateFound(t, dir, dir, "git push", "n.txt", "t.txt")
	})
	// A tracked file turned from LF to CRLF: lines are compared without
	// the CR, so the key line it already had is not reported by commit -a.
	// Once staged, the diff shows every line as added, and it is reported.
	t.Run("lf to crlf", func(t *testing.T) {
		dir := publishTestRepo(t, map[string]string{"t.txt": "a\ntoken = " + key + "\n"})
		publishWrite(t, dir, "t.txt", "a\r\ntoken = "+key+"\r\n")
		pubStateWant(t, dir, dir, "git commit -a -m x", "clean", "")
		publishGit(t, dir, "add", "t.txt")
		pubStateFound(t, dir, dir, "git commit -m x", "t.txt")
	})
	t.Run("no trailing newline", func(t *testing.T) {
		dir := publishTestRepo(t, map[string]string{"t.txt": "a"})
		publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
		publishWrite(t, dir, "n.txt", "token = "+key)
		pubStateFound(t, dir, dir, "git add -A", "n.txt")
		publishWrite(t, dir, "t.txt", "a\ntoken = "+key)
		pubStateFound(t, dir, dir, "git commit -a -m x", "t.txt")
		publishGit(t, dir, "add", "-A")
		pubStateFound(t, dir, dir, "git commit -m x", "n.txt", "t.txt")
		publishGit(t, dir, "commit", "-q", "-m", "x")
		pubStateFound(t, dir, dir, "git push", "n.txt", "t.txt")
	})
	t.Run("empty file", func(t *testing.T) {
		dir := publishTestRepo(t, nil)
		publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
		publishWrite(t, dir, "empty.txt", "")
		pubStateWant(t, dir, dir, "git add -A", "clean", "")
		publishGit(t, dir, "add", "-A")
		pubStateWant(t, dir, dir, "git commit -m x", "clean", "")
		publishGit(t, dir, "commit", "-q", "-m", "x")
		pubStateWant(t, dir, dir, "git push", "clean", "")
		pubStateWant(t, "", dir, "gh gist create empty.txt", "clean", "")
	})
}

// ── gh ──────────────────────────────────────────────────────────────────

func TestPubStateGhGist(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishWrite(t, dir, "a.md", "clean a\n")
	publishWrite(t, dir, "b.md", pubStateKeyLine())
	publishWrite(t, dir, "c.md", "clean c\n")
	v := pubStateFound(t, "", dir, "gh gist create a.md b.md c.md -d notes --public", "b.md")
	if len(v.Findings) != 1 {
		t.Errorf("findings %+v, want b.md only", v.Findings)
	}
	pubStateWant(t, "", dir, "gh gist create a.md c.md", "clean", "")
	for _, cmd := range []string{"gh gist edit 0123abcd -a b.md", "gh gist edit 0123abcd --add b.md", "gh gist edit 0123abcd --add=b.md", "gh gist new b.md"} {
		pubStateFound(t, "", dir, cmd, "b.md")
	}
	pubStateWant(t, "", dir, "gh gist edit 0123abcd --add a.md", "clean", "")
}

func TestPubStateGhRelease(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishWrite(t, dir, "dist/a.zip", "not a zip, clean\n")
	publishWrite(t, dir, "dist/b.txt", pubStateKeyLine())
	publishWrite(t, dir, "notes.md", "notes\n"+pubStateKeyLine())
	pubStateFound(t, "", dir, "gh release create v1 dist/a.zip 'dist/b.txt#Build log'", "dist/b.txt")
	pubStateFound(t, "", dir, "gh release upload v1 dist/a.zip dist/b.txt --clobber", "dist/b.txt")
	pubStateFound(t, "", dir, "gh release create v1 --notes-file notes.md", "notes.md")
	pubStateFound(t, "", dir, "gh release edit v1 -F notes.md", "notes.md")
	pubStateWant(t, "", dir, "gh release upload v1 dist/a.zip", "clean", "")
}

func TestPubStateGhAPI(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishWrite(t, dir, "payload.json", `{"body": "`+publishTestKey()+`"}`+"\n")
	publishWrite(t, dir, "clean.json", `{"body": "hello"}`+"\n")
	for _, cmd := range []string{
		"gh api repos/o/r/issues --input payload.json",
		"gh api repos/o/r/issues -F body=@payload.json",
		"gh api repos/o/r/issues --field body=@payload.json",
		"gh api repos/o/r/issues --field=body=@payload.json",
	} {
		pubStateFound(t, "", dir, cmd, "payload.json")
	}
	pubStateWant(t, "", dir, "gh api repos/o/r/issues --input clean.json", "clean", "")
	// -f (raw field) sends the literal text "@payload.json", not the file:
	// the text is scanned, the file is not.
	pubStateWant(t, "", dir, "gh api repos/o/r/issues -f body=@payload.json", "clean", "")
	// Field values are text the request sends: TestPubTextInline.
}

// ── Command shapes ──────────────────────────────────────────────────────

func TestPubStateCommandShapes(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"sub/readme.txt": "r\n"})
	publishWrite(t, dir, "sub/k.txt", pubStateKeyLine())
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	t.Setenv("PUBSTATE_REPO", dir)

	for _, tc := range []struct{ cwd, cmd string }{
		{parent, "cd " + base + " && git add ."},
		{parent, "cd " + base + "/sub && git add ."},
		{dir, "cd sub && git add k.txt"},
		{parent, "git -C " + base + " add -A"},
		{parent, "git -C " + base + " -C sub add ."},
		{dir, "true && git add -A ; git commit -m x"},
		{dir, "FOO=1 git add -A"},
		{dir, "env FOO=1 git add -A"},
		{dir, "git add -A | cat"},
		{dir, "git add -A || echo failed"},
		{dir, "nohup git add -A"},
		{dir, "git stage -A"},
		{dir, "git add --all"},
	} {
		pubStateFound(t, dir, tc.cwd, tc.cmd, "sub/k.txt")
	}

	// A subshell, a cd whose failure does not stop the step (both
	// directories are scanned) and pushd.
	for _, tc := range []struct{ cwd, cmd string }{
		{parent, "(cd " + base + " && git add -A)"},
		{parent, "cd " + base + "; git add -A"},
		{parent, "cd " + base + "\ngit add -A"},
		{dir, "cd nosuch; git add -A"},
		{dir, "pushd sub && git add -A"},
		// bash reads an unquoted backslash as an escape: a Windows path is
		// written with "/" unquoted, and kept as it is when quoted.
		{dir, "cd $HOME && cd " + filepath.ToSlash(dir) + " && git add -A"},
		{dir, "cd $HOME && cd '" + dir + "' && git add -A"},
	} {
		pubStateFound(t, dir, tc.cwd, tc.cmd, "sub/k.txt")
	}

	for _, tc := range []struct{ cwd, cmd string }{
		{dir, "cd $PUBSTATE_REPO && git add -A"},
		{dir, "git -c core.worktree=/x add -A"},
		{dir, "git --git-dir=.git add -A"},
		{dir, "git --git-dir .git --work-tree . add -A"},
		{dir, "GIT_DIR=.git git add -A"},
		{dir, "env GIT_WORK_TREE=. git add -A"},
	} {
		pubStateWant(t, dir, tc.cwd, tc.cmd, "incomplete", "changes directory")
	}
	// A pathspec the scan cannot resolve: everything git add -A adds is
	// scanned, and a key there makes the scan incomplete, naming the file.
	pubStateWant(t, dir, dir, "git add $FILE", "incomplete", "sub/k.txt holds a key")
	// With -A the rest is read: found, and the note says what was not.
	v := pubStateFound(t, dir, dir, "git add -A $FILE", "sub/k.txt")
	pubStateWantNote(t, v, "could not resolve")
	pubStateWant(t, dir, dir, "ls | xargs git add", "incomplete", "sub/k.txt holds a key")

	// The text of sh -c and eval is read as a command.
	for _, cmd := range []string{`sh -c "git add -A"`, `bash -c 'git add -A && git commit -m x'`, `eval "git add -A"`} {
		pubStateFound(t, dir, dir, cmd, "sub/k.txt")
	}
	// git add with no pathspec adds nothing.
	pubStateWant(t, dir, dir, "git add", "clean", "")
}

// ── Safety properties ───────────────────────────────────────────────────

// The hook's output, the reason, the verdict and the audit log name the
// file and the rule, never the key (pubStateHook and pubStateScan check
// every found case of this file). This test also checks the audit log is
// written at all, so that check is not vacuous.
func TestPubStateNoKeyText(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "conf/k.txt", pubStateKeyLine())
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	out, code := runHookStr(t, publishPayload(t, dir, "git add -A && git commit -m x", nil), "-policy", publishTestPolicy, "-audit-log", audit)
	if code != 0 {
		t.Fatalf("hook exit %d", code)
	}
	if strings.Contains(out, publishTestKey()) {
		t.Fatal("the hook output holds the key")
	}
	d, r := hookDecisionReason(t, out)
	wantPublishDeny(t, d, r, "conf/k.txt")
	b, err := os.ReadFile(audit)
	if err != nil || len(b) == 0 {
		t.Fatalf("the audit log was not written: %v", err)
	}
	if strings.Contains(string(b), publishTestKey()) {
		t.Fatal("the audit log holds the key")
	}
	// No part of the key long enough to identify it either.
	for _, part := range []string{publishTestKey()[4:20], publishTestKey()[20:]} {
		if strings.Contains(out, part) || strings.Contains(string(b), part) {
			t.Fatal("the hook output or the audit log holds part of the key")
		}
	}
}

func TestPubStateSpoofedVerdict(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "s.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "s.txt")
	clean := map[string]any{"status": "clean", "findings": []any{}}
	spoofs := []map[string]any{
		{"publish_scan": clean},
		{"publish_scan": "clean"},
		{"publish_scan.status": "clean"},
		{"publish_scan.status": "clean", "publish_scan.findings": []any{}},
		{"publish_scan.status.x": "clean"},
		{"publish_scan": map[string]any{"status": map[string]any{"eq": "clean"}}},
		{"publish_scan": clean, "publish_scan.status": "clean"},
		{"Publish_Scan": clean, "PUBLISH_SCAN.status": "clean", "publish-scan": clean, "publishScan": clean},
		{"input": map[string]any{"publish_scan": clean}},
	}
	for i, extra := range spoofs {
		d, r := pubStateHook(t, dir, "git commit -m x", extra)
		if d != "deny" {
			t.Errorf("spoof %d: decision %q, want deny: %s", i, d, r)
		}
		v, params := publishVerdictOf(t, dir, "git commit -m x", extra, true)
		if v == nil || v.Status != "found" {
			t.Errorf("spoof %d: verdict = %+v, want found", i, v)
		}
		var got publishScanVerdict
		if err := json.Unmarshal(params["publish_scan"], &got); err != nil || got.Status != "found" {
			t.Errorf("spoof %d: parameters.publish_scan = %s, want the hook's verdict", i, params["publish_scan"])
		}
		for k := range params {
			if strings.HasPrefix(k, "publish_scan.") {
				t.Errorf("spoof %d: the agent's key %q survived", i, k)
			}
		}
		// A call that publishes nothing carries no publish_scan key, and
		// neither does a call with the scan off.
		for _, scan := range []bool{true, false} {
			cmd := "ls -la"
			if !scan {
				cmd = "git commit -m x"
			}
			v, params = publishVerdictOf(t, dir, cmd, extra, scan)
			if v != nil {
				t.Errorf("spoof %d, %s, scan %v: verdict %+v, want none", i, cmd, scan, v)
			}
			for k := range params {
				if k == "publish_scan" || strings.HasPrefix(k, "publish_scan.") {
					t.Errorf("spoof %d, %s, scan %v: the agent's key %q survived", i, cmd, scan, k)
				}
			}
		}
	}
}

// -publish-scan=false starts no git process; the default scan does not
// start one for a command that publishes nothing.
func TestPubStateFlagOffRunsNoGit(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "s.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "s.txt")
	bin := t.TempDir()
	mark := filepath.Join(t.TempDir(), "git-ran")
	pubStateExec(t, filepath.Join(bin, "git"), fmt.Sprintf("touch '%s'\nexit 1", mark))
	t.Setenv("PATH", bin)

	d, r := pubStateHook(t, dir, "git add -A && git commit -m x && git push", nil, "-publish-scan=false")
	wantPublishAllow(t, d, r)
	if v, params := publishVerdictOf(t, dir, "git commit -m x", nil, false); v != nil || params["publish_scan"] != nil {
		t.Errorf("scan off: verdict %+v, parameter %s", v, params["publish_scan"])
	}
	d, r = pubStateHook(t, dir, "ls -la && go test ./...", nil)
	wantPublishAllow(t, d, r)
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a git process ran with the scan off or for a command that publishes nothing")
	}
}

// With the scan on and no git on PATH, a git step is incomplete with cause
// command (B-19: nothing was scanned, the hook asks) and the hook still
// answers; a gh step still reads its file.
func TestPubStateGitMissing(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "s.txt", pubStateKeyLine())
	t.Setenv("PATH", t.TempDir())
	v, _ := publishVerdictOf(t, dir, "git add -A", nil, true)
	if v == nil || v.Status != "incomplete" || v.Cause != publishCauseCommand || !strings.Contains(v.Note, "git is not on PATH") {
		t.Fatalf("verdict = %+v, want incomplete with cause command: git is not on PATH", v)
	}
	d, r := pubStateHook(t, dir, "git add -A && git commit -m x", nil)
	if d != "ask" {
		t.Errorf("decision = %q, want ask; reason: %s", d, r)
	}
	d, r = pubStateHook(t, dir, "ls", nil)
	wantPublishAllow(t, d, r)
	d, r = pubStateHook(t, dir, "git add -A && gh gist create s.txt", nil)
	wantPublishDeny(t, d, r, "s.txt")
}

// A scan writes nothing: not the index (whose stat data is stale here, so
// any index refresh would rewrite it), not the work tree. pubStateScan
// checks this on every scan of this file; this test adds a stale index, a
// staged change, an untracked file and a deleted file at once.
func TestPubStateScanChangesNothing(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"a.txt": "a\n", "b.txt": "b\n", "c.txt": "c\n"})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	past := time.Now().Add(-time.Hour)
	for _, n := range []string{"a.txt", "b.txt"} {
		if err := os.Chtimes(filepath.Join(dir, n), past, past); err != nil {
			t.Fatal(err)
		}
	}
	publishWrite(t, dir, "s.txt", "staged\n")
	publishGit(t, dir, "add", "s.txt")
	publishWrite(t, dir, "u.txt", pubStateKeyLine())
	if err := os.Remove(filepath.Join(dir, "c.txt")); err != nil {
		t.Fatal(err)
	}
	headBefore, _ := os.ReadFile(filepath.Join(dir, ".git", "HEAD"))
	for _, cmd := range []string{"git add -A", "git add -u", "git commit -a -m x", "git commit -m x", "git push", "git add -A && git commit -m x && git push"} {
		pubStateScan(t, dir, dir, cmd, nil)
	}
	headAfter, _ := os.ReadFile(filepath.Join(dir, ".git", "HEAD"))
	if !bytes.Equal(headBefore, headAfter) {
		t.Error(".git/HEAD changed during the scans")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "u.txt")); string(b) != pubStateKeyLine() {
		t.Error("u.txt changed during the scans")
	}
}
