package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The gaps the first security review of the publish scan found: each test
// is a way an agent could publish a key while the scan reported clean.

// A gitattributes "-diff" or "binary" makes git print "Binary files
// differ" for a text file. The scan reads the blob itself.
func TestPublishScanAttributesDoNotHideKey(t *testing.T) {
	publishTestBudget(t)
	for _, attr := range []string{"* -diff\n", "* binary\n"} {
		dir := publishTestRepo(t, nil)
		publishWrite(t, dir, ".git/info/attributes", attr)
		publishWrite(t, dir, "conf/app.txt", "token = "+publishTestKey()+"\n")
		publishGit(t, dir, "add", "conf/app.txt")
		d, r := publishRun(t, dir, "git commit -m x", nil)
		wantPublishDeny(t, d, r, "conf/app.txt")

		publishGit(t, dir, "commit", "-q", "-m", "x")
		d, r = publishRun(t, dir, "git push origin main", nil)
		wantPublishDeny(t, d, r, "conf/app.txt")
	}
}

// A text file with an image name, and a file with a NUL byte before the
// key, are scanned. A file that is a real image is not.
func TestPublishScanFileNameAndNULDoNotHideKey(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "assets/logo.png", "token = "+publishTestKey()+"\n")
	d, r := publishRun(t, dir, "git add -A", nil)
	wantPublishDeny(t, d, r, "assets/logo.png")
	publishGit(t, dir, "add", "-A")
	d, r = publishRun(t, dir, "git commit -m x", nil)
	wantPublishDeny(t, d, r, "assets/logo.png")

	nul := publishTestRepo(t, nil)
	publishWrite(t, nul, "data/blob.txt", "\x00token = "+publishTestKey()+"\n")
	d, r = publishRun(t, nul, "git add -A", nil)
	wantPublishDeny(t, d, r, "data/blob.txt")
	publishGit(t, nul, "add", "-A")
	d, r = publishRun(t, nul, "git commit -m x", nil)
	wantPublishDeny(t, d, r, "data/blob.txt")

	// A tracked file that gains a NUL byte and a key.
	mod := publishTestRepo(t, map[string]string{"data/table.txt": "a\nb\n"})
	publishWrite(t, mod, "data/table.txt", "a\x00\nb\ntoken = "+publishTestKey()+"\n")
	d, r = publishRun(t, mod, "git commit -a -m x", nil)
	wantPublishDeny(t, d, r, "data/table.txt")

	img := publishTestRepo(t, nil)
	publishWrite(t, img, "assets/real.png", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR token = "+publishTestKey()+"\n")
	v, _ := publishVerdictOf(t, img, "git add -A", nil, true)
	if v == nil || v.Status != "clean" {
		t.Fatalf("verdict for a binary image = %+v, want clean", v)
	}
}

// git add -f stages an ignored file. The scan reads it.
func TestPublishScanForceAddIgnoredFile(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{".gitignore": "local.txt\n"})
	publishWrite(t, dir, "local.txt", "token = "+publishTestKey()+"\n")
	d, r := publishRun(t, dir, "git add -f local.txt", nil)
	wantPublishDeny(t, d, r, "local.txt")
	d, r = publishRun(t, dir, "git add --force .", nil)
	wantPublishDeny(t, d, r, "local.txt")
	// Without -f git does not add the ignored file.
	v, _ := publishVerdictOf(t, dir, "git add .", nil, true)
	if v == nil || v.Status != "clean" {
		t.Fatalf("git add . of an ignored file: verdict = %+v, want clean", v)
	}
}

// A tracked symlink replaced by a regular file: git add stages the file.
func TestPublishScanSymlinkReplacedByFile(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	if err := os.Symlink("README.md", filepath.Join(dir, "link")); err != nil {
		t.Skip(err)
	}
	publishGit(t, dir, "add", "link")
	publishGit(t, dir, "commit", "-q", "-m", "link")
	if err := os.Remove(filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	publishWrite(t, dir, "link", "token = "+publishTestKey()+"\n")
	d, r := publishRun(t, dir, "git add link", nil)
	wantPublishDeny(t, d, r, "link")
}

// git push --recurse-submodules=on-demand or =only pushes commits the scan
// does not read. The verdict says so.
func TestPublishScanPushRecurseSubmodulesIncomplete(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	for _, cmd := range []string{"git push --recurse-submodules=on-demand", "git push --recurse-submodules only origin main"} {
		v, _ := publishVerdictOf(t, dir, cmd, nil, true)
		if v == nil || v.Status != "incomplete" || !strings.Contains(v.Note, "submodule") {
			t.Fatalf("%s: verdict = %+v, want incomplete naming submodules", cmd, v)
		}
	}
	v, _ := publishVerdictOf(t, dir, "git push --recurse-submodules=check", nil, true)
	if v == nil || v.Status != "clean" {
		t.Fatalf("--recurse-submodules=check: verdict = %+v, want clean", v)
	}
}

// A FIFO named as a gist file does not hang the hook.
func TestPublishScanFIFONoHang(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	if err := exec.Command("mkfifo", filepath.Join(dir, "pipe.md")).Run(); err != nil {
		t.Skip("mkfifo: ", err)
	}
	done := make(chan *publishScanVerdict, 1)
	go func() { done <- scanPublishContent([]string{"gh gist create pipe.md"}, dir, "") }()
	select {
	case v := <-done:
		if v == nil || v.Status != "incomplete" {
			t.Fatalf("verdict = %+v, want incomplete", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the scan hung on a FIFO")
	}
}
