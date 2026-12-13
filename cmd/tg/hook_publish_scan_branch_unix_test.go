//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
)

// Tests for the branches a condition-coverage run (gobco) showed no test
// took: git failing at each step, git printing output the scan cannot read,
// files that cannot be read, and the guards of the parsers.

// pubBranchFakeGit puts a git on PATH that fails, or prints the file out,
// for the subcommand sub, and runs the real git for every other one. Call it
// after the test has set up its repository.
func pubBranchFakeGit(t *testing.T, sub, out string) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not on PATH")
	}
	action := "echo 'fatal: fake failure' >&2; exit 9"
	if out != "" {
		f := filepath.Join(t.TempDir(), "out")
		if err := os.WriteFile(f, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		action = "cat " + f + "; exit 0"
	}
	pubThreadFakeGit(t, "for a in \"$@\"; do\n  case \"$a\" in\n    "+sub+") "+action+";;\n  esac\ndone\nexec "+real+" \"$@\"\n")
}

// pubBranchRepo is a repository with a remote-tracking ref, one unpushed
// commit, a staged text file, a staged binary file, a changed tracked file
// and an untracked file. No file holds a key.
func pubBranchRepo(t *testing.T) string {
	t.Helper()
	dir := publishTestRepo(t, map[string]string{"t.txt": "one\n"})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishWrite(t, dir, "c.txt", "committed\n")
	publishGit(t, dir, "add", "c.txt")
	publishGit(t, dir, "commit", "-q", "-m", "c")
	publishWrite(t, dir, "s.txt", "staged\n")
	publishWrite(t, dir, "s.dat", "bin\x00ary\n")
	publishGit(t, dir, "add", "s.txt", "s.dat")
	publishWrite(t, dir, "t.txt", "one\ntwo\n")
	publishWrite(t, dir, "u.txt", "untracked\n")
	return dir
}

func pubBranchWantIncomplete(t *testing.T, dir, cmd, note string) {
	t.Helper()
	v, err := pubThreadScan(dir, cmd)
	if err != nil || v == nil || v.Status != "incomplete" || !strings.Contains(v.Note, note) {
		t.Errorf("%s: verdict = %+v, err %v, want incomplete: %s", cmd, v, err, note)
	}
}

// git fails at one step of the scan: the status is incomplete, never clean.
func TestPubBranchGitStepFails(t *testing.T) {
	publishTestBudget(t)
	for _, c := range []struct{ sub, cmd, note string }{
		{"rev-parse", "git add -A", "git could not read the repository"},
		{"ls-files", "git add -A", "a git command failed"},
		{"ls-files", "git add -u", "a git command failed"},
		{"ls-files", "git commit -a -m x", "a git command failed"},
		{"cat-file", "git add -u", "a git command failed"},
		{"cat-file", "git commit -m x", "a git command failed"},
		{"diff", "git commit -m x", "a git command failed"},
		{"for-each-ref", "git push", "a git command failed"},
		{"rev-list", "git push", "a git command failed"},
		{"log", "git push", "a git command failed"},
	} {
		t.Run(c.sub+" "+c.cmd, func(t *testing.T) {
			dir := pubBranchRepo(t)
			pubBranchFakeGit(t, c.sub, "")
			pubBranchWantIncomplete(t, dir, c.cmd, c.note)
		})
	}
}

// git prints output the scan cannot read.
func TestPubBranchGitPrintsOddOutput(t *testing.T) {
	publishTestBudget(t)
	for _, c := range []struct{ name, sub, out, cmd, note string }{
		{"two lines", "rev-parse", "true\n/x\n", "git add -A", "git could not read the repository"},
		{"not a work tree", "rev-parse", "false\n/x\nsha1\n", "git add -A", "git could not read the repository"},
		{"relative top", "rev-parse", "true\nrel\nsha1\n", "git add -A", "git could not read the repository"},
		{"object format", "rev-parse", "true\n/x\nsha3\n", "git add -A", "the repository object format sha3 is not supported"},
		{"index entry without a tab", "ls-files", "100644 abc 0 name\x00", "git add -u", "git printed an index entry the scan cannot read"},
		{"index entry with two fields", "ls-files", "100644 abc\tname\x00", "git add -u", "git printed an index entry the scan cannot read"},
		{"commit count", "rev-list", "many\n", "git push", "git printed a commit count the scan cannot read"},
		{"binary line", "diff", "diff --git a/x b/x\nindex 1..2\nBinary files a/x and b/y differ\n", "git commit -m x", "git printed a binary file line the scan cannot read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := pubBranchRepo(t)
			pubBranchFakeGit(t, c.sub, c.out)
			pubBranchWantIncomplete(t, dir, c.cmd, c.note)
		})
	}
}

func TestPubBranchAttachGuards(t *testing.T) {
	if attachPublishScan(nil, "/x", true) != nil {
		t.Error("nil envelope: want no verdict")
	}
	for _, p := range []string{"null", "[1]", "{", ""} {
		env := &domain.ActionEnvelope{ToolName: "bash", ToolGroup: "shell", Parameters: json.RawMessage(p)}
		if attachPublishScan(env, "/x", true) != nil || string(env.Parameters) != p {
			t.Errorf("parameters %q: want no verdict and no change, got %q", p, env.Parameters)
		}
	}
	// A call that is not a shell call gets no verdict, and the value the
	// agent wrote is still removed.
	env := &domain.ActionEnvelope{ToolName: "Write", ToolGroup: "file_write",
		Parameters: json.RawMessage(`{"file_path":"a","content":"git add -A","publish_scan":{"status":"clean"},"publish_scan.status":"clean"}`)}
	if v := attachPublishScan(env, "/x", true); v != nil {
		t.Errorf("Write call: verdict = %+v, want none", v)
	}
	if strings.Contains(string(env.Parameters), "publish_scan") {
		t.Errorf("the agent's publish_scan value is still there: %s", env.Parameters)
	}
}

// A call with no working directory: nothing is read, the status is incomplete.
func TestPubBranchNoWorkDir(t *testing.T) {
	pubBranchWantIncomplete(t, "", "git add -A", "the harness reported no working directory")
	pubBranchWantIncomplete(t, "relative/dir", "git push", "the harness reported no working directory")
}

func TestPubBranchHomeUnknown(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	t.Setenv("HOME", "")
	pubBranchWantIncomplete(t, dir, "gh gist create ~/a.txt", "the home directory is unknown")
	pubBranchWantIncomplete(t, dir, "cd ~/r && git add -A", "the home directory is unknown")
	pubBranchWantIncomplete(t, dir, "git -C ~ add -A", "the home directory is unknown")
}

// publishGitEnv passes PATH and HOME only when they are set.
func TestPubBranchGitEnvWithoutHome(t *testing.T) {
	old, had := os.LookupEnv("HOME")
	if err := os.Unsetenv("HOME"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv("HOME", old)
		}
	})
	for _, e := range publishGitEnv() {
		if strings.HasPrefix(e, "HOME=") {
			t.Errorf("HOME is in the git environment though it is unset: %q", e)
		}
	}
}

// Files the scan skips by path, and files named or reached twice.
func TestPubBranchSkipsAndRepeats(t *testing.T) {
	publishTestBudget(t)
	key := "token = " + publishTestKey() + "\n"
	notFound := func(t *testing.T, dir, cmd string) {
		t.Helper()
		v, err := pubThreadScan(dir, cmd)
		if err != nil || v == nil || v.Status == "found" || len(v.Findings) != 0 {
			t.Errorf("%s: verdict = %+v, err %v, want no finding", cmd, v, err)
		}
	}
	found := func(t *testing.T, dir, cmd string, n int) {
		t.Helper()
		v, err := pubThreadScan(dir, cmd)
		if err != nil || v == nil || v.Status != "found" || len(v.Findings) != n {
			t.Errorf("%s: verdict = %+v, err %v, want found with %d finding(s)", cmd, v, err, n)
		}
	}
	// A skipped file is scanned for the strict formats only: a GitHub key
	// is found, a key of another format is not.
	other := "token = " + pubR5SlackKey() + "\n"
	t.Run("tracked lock file changed", func(t *testing.T) {
		dir := publishTestRepo(t, map[string]string{"go.sum": "x\n"})
		publishWrite(t, dir, "go.sum", "x\n"+other)
		notFound(t, dir, "git add -u")
		notFound(t, dir, "gh gist create go.sum")
		publishGit(t, dir, "add", "go.sum")
		notFound(t, dir, "git commit -m x")
		publishWrite(t, dir, "go.sum", "x\n"+key)
		found(t, dir, "git add -u", 1)
		found(t, dir, "gh gist create go.sum", 1)
		publishGit(t, dir, "add", "go.sum")
		found(t, dir, "git commit -m x", 1)
	})
	t.Run("tracked image changed", func(t *testing.T) {
		dir := publishTestRepo(t, map[string]string{"x.png": "\x89PNG\x00\n"})
		publishWrite(t, dir, "x.png", "\x89PNG\x00\n"+other)
		notFound(t, dir, "git add -u")
		publishWrite(t, dir, "x.png", "\x89PNG\x00\n"+key)
		found(t, dir, "git add -u", 1)
	})
	t.Run("staged binary in a third-party path", func(t *testing.T) {
		dir := publishTestRepo(t, nil)
		publishWrite(t, dir, "vendor/github.com/o/r/b.dat", "bin\x00\n"+key)
		publishGit(t, dir, "add", "-A")
		notFound(t, dir, "git commit -m x")
	})
	// vendor/ is third-party only under a Go module host, as in gitleaks.
	t.Run("staged binary in the project's own vendor directory", func(t *testing.T) {
		dir := publishTestRepo(t, nil)
		publishWrite(t, dir, "vendor/b.dat", "bin\x00\n"+key)
		publishGit(t, dir, "add", "-A")
		found(t, dir, "git commit -m x", 1)
	})
	t.Run("two staged binaries with one content", func(t *testing.T) {
		dir := publishTestRepo(t, nil)
		publishWrite(t, dir, "a.dat", "bin\x00\n"+key)
		publishWrite(t, dir, "b.dat", "bin\x00\n"+key)
		publishGit(t, dir, "add", "-A")
		found(t, dir, "git commit -m x", 1)
	})
	t.Run("one file reached twice", func(t *testing.T) {
		dir := publishTestRepo(t, nil)
		publishWrite(t, dir, "k.txt", key)
		found(t, dir, "git add -A && git add -A", 1)
		found(t, dir, "gh gist create k.txt k.txt ./k.txt", 1)
		found(t, dir, "git add k.txt && gh gist create k.txt", 1)
	})
}

// The index blob is over 256 KiB and the file is now small: the old content
// is read in part, so the lines the file adds are not all known.
func TestPubBranchTrackedBlobOverCap(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"big.txt": pubStateFiller(300 << 10)})
	publishWrite(t, dir, "big.txt", "small\n")
	pubBranchWantIncomplete(t, dir, "git add -u", "a file over 256 KiB is scanned in part")
}

func TestPubBranchUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 000")
	}
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "locked.txt", "token = "+publishTestKey()+"\n")
	if err := os.Chmod(filepath.Join(dir, "locked.txt"), 0); err != nil {
		t.Fatal(err)
	}
	pubBranchWantIncomplete(t, dir, "git add -A", "a file could not be read")
	pubBranchWantIncomplete(t, dir, "gh gist create locked.txt", "a file the command names could not be read")
}

// A merge commit that itself changes a binary file: the combined diff names
// no blob, so the push is incomplete.
func TestPubBranchMergeChangesBinary(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"b.dat": "bin\x00one\n", "a.txt": "a\n"})
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishGit(t, dir, "checkout", "-q", "-b", "side")
	publishWrite(t, dir, "b.dat", "bin\x00side\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "side")
	publishGit(t, dir, "checkout", "-q", "main")
	publishWrite(t, dir, "b.dat", "bin\x00main\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "main")
	cmd := exec.Command("git", "-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "merge", "-q", "side")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if err := cmd.Run(); err == nil {
		t.Fatal("the merge did not conflict")
	}
	publishWrite(t, dir, "b.dat", "bin\x00merged\ntoken = "+publishTestKey()+"\n")
	publishGit(t, dir, "add", "b.dat")
	publishGit(t, dir, "commit", "-q", "-m", "merge")
	v, err := pubThreadScan(dir, "git push")
	if err != nil || v == nil || v.Status != "found" || len(v.Findings) != 1 || v.Findings[0].File != "b.dat" {
		t.Errorf("verdict = %+v, err %v, want one finding in b.dat", v, err)
	}
}

// git names the binary file of a merge commit only in the "diff --cc" line.
func TestPubBranchMergeBinaryLines(t *testing.T) {
	id, zero := strings.Repeat("ab", 20), strings.Repeat("0", 40)
	out := strings.Join([]string{
		"diff --cc b.dat", "index " + id + "," + id + ".." + id, "Binary files differ",
		"diff --cc gone.dat", "index " + id + "," + id + ".." + zero, "deleted file mode 100644,100644", "Binary files differ",
		`diff --combined "sp ace\"q.dat"`, "index " + zero + "," + zero + ".." + id, "new file mode 100644", "Binary files differ",
	}, "\n")
	_, _, bins, bad := parseAddedDiffLines([]byte(out))
	want := []diffBinary{{name: "b.dat", blob: id}, {name: `sp ace"q.dat`, blob: id}}
	if bad || !reflect.DeepEqual(bins, want) {
		t.Errorf("binaries = %+v, bad = %v, want %+v", bins, bad, want)
	}
	for _, o := range []string{
		"Binary files differ",
		"diff --cc b.dat\nBinary files differ",
		"diff --cc \"b.dat\nindex " + id + "," + id + ".." + id + "\nBinary files differ",
		"diff --git a/b.dat b/b.dat\nindex " + id + ".." + id + "\nBinary files differ",
	} {
		if _, _, bins, bad := parseAddedDiffLines([]byte(o)); !bad || len(bins) != 0 {
			t.Errorf("%q: binaries = %+v, bad = %v, want bad and none", o, bins, bad)
		}
	}
}

// pushed ignores an empty ref name and one that starts with "-".
func TestPubBranchPushedIgnoresOddRevs(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishWrite(t, dir, "k.txt", "token = "+publishTestKey()+"\n")
	publishGit(t, dir, "add", "-A")
	publishGit(t, dir, "commit", "-q", "-m", "k")
	ctx, cancel := context.WithTimeout(context.Background(), publishScanBudget)
	defer cancel()
	s := &publishScanner{ctx: ctx, repos: map[string]*publishRepo{}, seenFile: map[string]bool{}, seenFinding: map[engine.PublishFinding]bool{}}
	s.pushed(dir, engine.PublishStep{Revs: []string{"", "--output=/tmp/x", "HEAD", "main"}})
	if len(s.notes) != 0 || len(s.findings) != 1 || s.findings[0].File != "k.txt" {
		t.Errorf("notes = %q, findings = %+v, want one finding in k.txt", s.notes, s.findings)
	}
}

func TestPubBranchParserGuards(t *testing.T) {
	lines := func(l ...string) []byte { return []byte(strings.Join(l, "\n")) }
	// A combined hunk: "\ No newline" inside it, a line shorter than the
	// parent columns, a hunk before any file name, the "diff --combined"
	// header.
	files, order, _, bad := parseAddedDiffLines(lines(
		"@@@ -1 -1 +1,2 @@@",
		"++no file yet",
		`\ No newline at end of file`,
		"++still none",
		"diff --combined a.txt",
		"+++ b/a.txt",
		"@@@ -1 -1 +1,3 @@@",
		"++one",
		`\ No newline at end of file`,
		"+",
		"diff --git a/b.txt b/b.txt",
		"index",
		"+++ b/b.txt",
		"@@ -0,0 +1 @@",
		"+two",
		"Binary files a/x and b/x",
	))
	if bad || !reflect.DeepEqual(order, []string{"a.txt", "b.txt"}) ||
		!reflect.DeepEqual(files["a.txt"], []string{"one"}) || !reflect.DeepEqual(files["b.txt"], []string{"two"}) {
		t.Errorf("order = %q, files = %q, bad = %v", order, files, bad)
	}
	if p, n := combinedHunk("@@@@ -1 -1 +1"); p != 0 || n != 0 {
		t.Errorf("combinedHunk of a header with too few ranges = (%d, %d), want (0, 0)", p, n)
	}
	// The cap callback runs once, at the first write past the cap.
	calls := 0
	w := &cappedWriter{max: 4, onCap: func() { calls++ }}
	for _, p := range []string{"ab", "cdef", "gh"} {
		_, _ = w.Write([]byte(p))
	}
	if calls != 1 || !w.capped || !bytes.Equal(w.buf.Bytes(), []byte("abcd")) {
		t.Errorf("calls = %d, capped = %v, buf = %q", calls, w.capped, w.buf.Bytes())
	}
}
