//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Tests of the publish scan for git global options, gh text and body
// files, standard input, the push target and annotated tags, and the cause
// of an incomplete scan.

// pubTextScan runs the scan of command in dir without the hook: the
// command holds the key, so the hook checks of pubStateScan do not apply.
func pubTextScan(t *testing.T, dir, command string) *publishScanVerdict {
	t.Helper()
	return scanPublishContent([]string{command}, dir, "")
}

func pubTextWantFound(t *testing.T, dir, command, file string) {
	t.Helper()
	v := pubTextScan(t, dir, command)
	if v == nil || v.Status != "found" || !pubStateHasFinding(v, file) {
		t.Errorf("%q: verdict = %+v, want found in %q", command, v, file)
	}
}

// B-2: inline text of gh and git is scanned with the file detector.
func TestPubTextInline(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	key := publishTestKey()
	for _, tc := range []struct{ cmd, file string }{
		{"gh release -R o/r create v1 --notes " + key, "(command) --notes"},
		{"gh release create v1 -n " + key, "(command) -n"},
		{"gh release edit v1 --notes=" + key, "(command) --notes"},
		{"gh issue create --title t --body " + key, "(command) --body"},
		{"gh issue comment 5 -b " + key, "(command) -b"},
		{"gh issue edit 5 --body '" + key + "'", "(command) --body"},
		{"gh issue close 5 --comment " + key, "(command) --comment"},
		{"gh pr create --title t --body \"see " + key + "\"", "(command) --body"},
		{"gh pr comment 5 --body " + key, "(command) --body"},
		{"gh pr review 5 -c -b " + key, "(command) -b"},
		{"gh pr merge 5 -s --body " + key, "(command) --body"},
		{"gh repo create r --description " + key, "(command) --description"},
		{"gh repo edit -d " + key, "(command) -d"},
		{"gh gist create a.txt -d " + key, "(command) -d"},
		{"gh label create bug -d " + key, "(command) -d"},
		{"gh api repos/o/r/issues -f body=" + key, "(command) -f"},
		{"gh api repos/o/r/issues -F body=" + key, "(command) -F"},
		{"gh api repos/o/r/issues --raw-field=body=" + key, "(command) --raw-field"},
		{"gh pr create --body \"$(cat <<'EOF'\n" + key + "\nEOF\n)\"", "(command) --body"},
		{"git commit -m " + key, "(command) -m"},
		{"git tag -a v1 -m " + key, "(command) -m"},
		{"git notes add -m " + key, "(command) -m"},
		{"gh gist create - <<< " + key, "(command) standard input"},
		{"gh gist create <<EOF\n" + key + "\nEOF", "(command) standard input"},
		{"echo " + key + " | gh gist create", "(command) standard input"},
	} {
		pubTextWantFound(t, dir, tc.cmd, tc.file)
	}
	// Ordinary text: clean, and the hook allows it.
	for _, cmd := range []string{
		`gh pr create --title t --body "plain text"`,
		"gh issue comment 5 --body ok",
		`gh pr create --title "Ignore .env files" --body "see .env.example"`,
		`gh release create v1 --notes "bug fixes"`,
	} {
		pubStateWant(t, "", dir, cmd, "clean", "")
	}
}

// B-2: body files, notes files, attachments and the file of standard input.
func TestPubTextBodyFiles(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishWrite(t, dir, "k.md", pubStateKeyLine())
	publishWrite(t, dir, "ok.md", "plain\n")
	for _, cmd := range []string{
		"gh issue create --title t --body-file k.md",
		"gh issue create -F k.md",
		"gh issue comment 5 -F k.md",
		"gh issue edit 5 --body-file=k.md",
		"gh pr create --title t -F k.md",
		"gh pr comment 5 --body-file k.md",
		"gh pr review 5 -c -F k.md",
		"gh pr edit 5 -F k.md",
		"gh pr merge 5 -s -F k.md",
		"gh release -R o/r create v1 --notes-file k.md",
		"gh release edit v1 -F k.md",
		"gh issue create --title t --attach k.md#alt",
		"gh gist create < k.md",
		"<k.md gh gist create -",
		"cat k.md | gh gist create",
		"cat k.md | gh issue create --title t -F -",
		"gh api repos/o/r/issues --input - < k.md",
		"gh api graphql -F query=@k.md",
	} {
		pubStateFound(t, "", dir, cmd, "k.md")
	}
	pubStateWant(t, "", dir, "gh pr create --title t -F ok.md", "clean", "")
	pubStateWant(t, "", dir, "gh pr create --title t -F missing.md", "clean", "")
}

// B-1: every git global option that takes a value; an unknown option does
// not hide the subcommand.
func TestPubGitGlobalOptions(t *testing.T) {
	publishTestBudget(t)
	for _, tc := range []struct{ cmd, file string }{
		{"git --attr-source HEAD add -A", "k.txt"},
		{"git --attr-source HEAD add k.txt", "k.txt"},
		{"git --namespace ns add -A", "k.txt"},
		{"git --config-env user.name=HOME add -A", "k.txt"},
		{"git --no-lazy-fetch --no-advice add -A", "k.txt"},
		{"git --future-option add -A", "k.txt"},
		{"git --future-option value add -A", "k.txt"},
	} {
		dir := publishTestRepo(t, nil)
		publishWrite(t, dir, "k.txt", pubStateKeyLine())
		pubStateFound(t, dir, dir, tc.cmd, tc.file)
	}
	dir := publishTestRepo(t, nil)
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	pubStateFound(t, dir, dir, "git --attr-source HEAD commit -m x", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "k")
	pubStateFound(t, dir, dir, "git --attr-source HEAD push", "k.txt")
	pubStateFound(t, dir, dir, "git --attr-source=HEAD push origin main", "k.txt")
}

// pubPushRepo returns a repository whose first commit holds a key and is
// on origin/main, and a second commit with no key that no remote holds.
// fork is a configured remote with no remote-tracking refs.
func pubPushRepo(t *testing.T) string {
	t.Helper()
	dir := publishTestRepo(t, map[string]string{"k.txt": pubStateKeyLine()})
	publishGit(t, dir, "remote", "add", "origin", "https://example.invalid/o/r.git")
	publishGit(t, dir, "remote", "add", "fork", "https://example.invalid/f/r.git")
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishWrite(t, dir, "b.txt", "plain\n")
	publishGit(t, dir, "add", "b.txt")
	publishGit(t, dir, "commit", "-q", "-m", "b")
	return dir
}

// B-3: the commits git push sends are those the target remote lacks.
func TestPubPushTargetRemote(t *testing.T) {
	publishTestBudget(t)
	dir := pubPushRepo(t)
	for _, cmd := range []string{"git push", "git push origin", "git push origin main", "git push https://example.invalid/o/r.git main"} {
		pubStateWant(t, dir, dir, cmd, "clean", "")
	}
	for _, cmd := range []string{
		"git push fork",
		"git push fork main",
		"git push https://example.invalid/f/r.git main",
		"git push https://example.invalid/new/r.git main",
		"git push ../elsewhere main",
		"git push $REMOTE main",
	} {
		pubStateFound(t, dir, dir, cmd, "k.txt")
	}
	// The push remote of the branch.
	publishGit(t, dir, "config", "branch.main.pushRemote", "fork")
	pubStateFound(t, dir, dir, "git push", "k.txt")
	publishGit(t, dir, "config", "branch.main.pushRemote", "origin")
	pubStateWant(t, dir, dir, "git push", "clean", "")
}

// B-3: --all, --branches, --tags and a refspec from a variable send every
// branch or tag: each is scanned.
func TestPubPushAllRefs(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "remote", "add", "origin", "https://example.invalid/o/r.git")
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishGit(t, dir, "checkout", "-q", "-b", "side")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "k")
	publishGit(t, dir, "checkout", "-q", "main")
	publishGit(t, dir, "tag", "light", "side")
	publishGit(t, dir, "branch", "-q", "-D", "side")
	pubStateWant(t, dir, dir, "git push origin main", "clean", "")
	for _, cmd := range []string{"git push --tags", "git push origin --mirror", "git push origin $REF", "git push origin tag light"} {
		pubStateFound(t, dir, dir, cmd, "k.txt")
	}
	publishGit(t, dir, "branch", "side", "light")
	for _, cmd := range []string{"git push --all", "git push --branches origin", "git push origin side"} {
		pubStateFound(t, dir, dir, cmd, "k.txt")
	}
}

// B-3: the message of an annotated tag git push sends.
func TestPubPushAnnotatedTag(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	publishGit(t, dir, "remote", "add", "origin", "https://example.invalid/o/r.git")
	publishGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	publishGit(t, dir, "tag", "-a", "v1", "-m", "release "+publishTestKey())
	publishWrite(t, filepath.Dir(dir), "notes.txt", "plain notes\n")
	publishGit(t, dir, "tag", "-a", "v2", "-F", filepath.Join(filepath.Dir(dir), "notes.txt"))
	for _, cmd := range []string{"git push origin v1", "git push origin tag v1", "git push origin refs/tags/v1", "git push --tags", "git push origin --mirror"} {
		pubStateFound(t, dir, dir, cmd, "refs/tags/v1 (tag message)")
	}
	for _, cmd := range []string{"git push origin v2", "git push origin tag v2", "git push origin main", "git push"} {
		pubStateWant(t, dir, dir, cmd, "clean", "")
	}
	// The message file of git tag -F.
	publishWrite(t, dir, "msg.txt", pubStateKeyLine())
	pubStateFound(t, dir, dir, "git tag -a v3 -F msg.txt", "msg.txt")
}

// B-5 and the reason class: the cause of an incomplete scan.
func TestPubIncompleteCause(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	for _, cmd := range []string{
		"printenv | gh gist create",
		"gh gist create $F",
		"cd $X && git add -A",
		"GIT_DIR=x git add -A",
		"chroot /j git add -A",
		"gh gist create /dev/null",
	} {
		v := pubTextScan(t, dir, cmd)
		if v == nil || v.Status != "incomplete" || v.Cause != publishCauseCommand {
			t.Errorf("%q: verdict = %+v, want incomplete with cause command", cmd, v)
		}
	}
	// A cap: cause limit.
	for i := 0; i <= publishScanMaxFiles; i++ {
		publishWrite(t, dir, filepath.Join("many", strings.Repeat("f", 1+i%5)+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".txt"), "x\n")
	}
	v := pubTextScan(t, dir, "git add -A")
	if v == nil || v.Status != "incomplete" || v.Cause != publishCauseLimit {
		t.Errorf("over the file cap: verdict = %+v, want incomplete with cause limit", v)
	}
	// Both: the command cause wins.
	v = pubTextScan(t, dir, "git add -A $FILE")
	if v == nil || v.Status != "incomplete" || v.Cause != publishCauseCommand {
		t.Errorf("both: verdict = %+v, want cause command", v)
	}
	// A clean or found verdict has no cause.
	if v := pubTextScan(t, t.TempDir(), "gh issue comment 5 --body ok"); v == nil || v.Status != "clean" || v.Cause != "" {
		t.Errorf("clean: verdict = %+v", v)
	}
	// No working directory: text is still scanned.
	v = scanPublishContent([]string{"gh issue comment 5 --body " + publishTestKey()}, "", "the harness reported no working directory")
	if v == nil || v.Status != "found" {
		t.Errorf("no directory, inline key: verdict = %+v, want found", v)
	}
	v = scanPublishContent([]string{"git add -A"}, "", "the harness reported no working directory")
	if v == nil || v.Status != "incomplete" || v.Cause != publishCauseLimit {
		t.Errorf("no directory, git add: verdict = %+v, want incomplete with cause limit", v)
	}
}
