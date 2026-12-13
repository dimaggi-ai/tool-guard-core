package main

import (
	"os"
	"path/filepath"
	"testing"
)

// publishR6Repo makes a repository whose main is pushed to a bare origin,
// with an unpushed branch feat whose commit adds feat.txt with a key, an
// untracked cfg.txt with a key, a patch key.patch that adds a key to
// README.md, and a stash that adds a key to app.txt. HOME is a temporary
// directory.
func publishR6Repo(t *testing.T) string {
	t.Helper()
	publishTestBudget(t)
	t.Setenv("HOME", t.TempDir())
	bare := t.TempDir()
	publishGit(t, bare, "init", "-q", "--bare", "-b", "main")
	dir := publishTestRepo(t, map[string]string{"README.md": "# r\n", "app.txt": "one\n"})
	publishGit(t, dir, "remote", "add", "origin", bare)
	publishGit(t, dir, "push", "-q", "origin", "main")
	publishGit(t, dir, "checkout", "-q", "-b", "clean")
	publishWrite(t, dir, "notes.txt", "no key here\n")
	publishGit(t, dir, "add", "notes.txt")
	publishGit(t, dir, "commit", "-q", "-m", "notes")
	publishGit(t, dir, "checkout", "-q", "-b", "feat", "main")
	publishWrite(t, dir, "feat.txt", "k = "+publishTestKey()+"\n")
	publishGit(t, dir, "add", "feat.txt")
	publishGit(t, dir, "commit", "-q", "-m", "feat")
	publishGit(t, dir, "checkout", "-q", "main")
	publishWrite(t, dir, "app.txt", "one\nk = "+publishTestKey()+"\n")
	publishGit(t, dir, "stash", "-q")
	publishWrite(t, dir, "cfg.txt", "token = "+publishTestKey()+"\n")
	patch := "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n # r\n+k = " + publishTestKey() + "\n"
	if err := os.WriteFile(filepath.Join(dir, "key.patch"), []byte(patch), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "info", "exclude"), []byte("key.patch\ncfg.txt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// R6-hook-01: a git command that moves HEAD, a branch, a tag or the index
// before a git commit or git push of the same call brought in a key the
// scan did not see: the call was allowed with status clean.
func TestPublishScanR6StateChangeBeforePublish(t *testing.T) {
	dir := publishR6Repo(t)
	for _, tc := range []struct{ cmd, file string }{
		{"git merge feat && git push", "feat.txt"},
		{"git merge --ff-only feat && git push origin main", "feat.txt"},
		{"git rebase feat && git push", "feat.txt"},
		{"git cherry-pick feat && git push", "feat.txt"},
		{"git reset --hard feat && git push", "feat.txt"},
		{"git reset --soft feat && git push", "feat.txt"},
		{"git checkout feat && git push origin HEAD", "feat.txt"},
		{"git checkout feat -- feat.txt && git commit -m x && git push", "feat.txt"},
		{"git restore --source feat --staged --worktree feat.txt && git commit -m x", "feat.txt"},
		{"git read-tree feat && git commit -m x", "feat.txt"},
		{"git branch -f main feat && git push origin main", "feat.txt"},
		{"git branch new feat && git push origin new", "feat.txt"},
		{"git checkout -b new feat && git push -u origin new", "feat.txt"},
		{"git tag v9 feat && git push origin v9", "feat.txt"},
		{"git update-ref refs/heads/main feat && git push", "feat.txt"},
		{"git pull . feat && git push", "feat.txt"},
		{"sh -c 'git merge feat' && git push", "feat.txt"},
		{"git stash pop && git commit -am x", "app.txt"},
		{"git stash apply && git add app.txt && git commit -m x", "app.txt"},
		{"git update-index --add cfg.txt && git commit -m x && git push", "cfg.txt"},
		{"git update-index --add -- cfg.txt", "cfg.txt"},
		{"git apply --cached key.patch && git commit -m x", "key.patch"},
		{"git apply --index key.patch && git commit -m x", "key.patch"},
		{"git apply key.patch && git commit -am x", "key.patch"},
		{"git am key.patch", "key.patch"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			d, r := publishRun(t, dir, tc.cmd, nil)
			wantPublishDeny(t, d, r, tc.file)
		})
	}
}

// The same commands without a key to bring in, and the ordinary forms of
// them, stay allowed: the scan only adds commits that HEAD and the remotes
// do not hold, and only when a later step publishes.
func TestPublishScanR6StateChangeOrdinaryAllowed(t *testing.T) {
	dir := publishR6Repo(t)
	for _, cmd := range []string{
		"git merge clean && git push",
		"git checkout clean && git push -u origin clean",
		"git checkout -b fix && git add app.txt && git commit -m x && git push -u origin fix",
		"git switch -c fix2 clean && git push -u origin fix2",
		"git pull --rebase && git push",
		"git fetch && git rebase origin/main && git push",
		"git reset --hard origin/main && git push",
		"git reset --soft HEAD~1 && git commit -m squash",
		"git rebase -i HEAD~1 && git push -f",
		// A stash made by the same call is the work tree, not the stash
		// with the key.
		"git stash && git pull && git stash pop && git push",
		"git stash -u && git pull --rebase && git stash pop && git commit -am x",
		// Nothing after the command publishes.
		"git merge feat",
		"git checkout feat",
		"git stash pop",
		"git apply key.patch",
		"git merge feat && git log --oneline -3",
		"git update-index --assume-unchanged app.txt && git commit -am x",
		"git apply --check key.patch && git commit -m x",
		"git branch -D feat && git push",
	} {
		t.Run(cmd, func(t *testing.T) {
			v, _ := publishVerdictOf(t, dir, cmd, nil, true)
			d, r := publishRun(t, dir, cmd, nil)
			if v != nil && v.Status != "clean" {
				t.Errorf("verdict = %+v, want clean or none", v)
			}
			wantPublishAllow(t, d, r)
		})
	}
}
