//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 5 of the publish scan: commit messages, standard input built by
// echo, printf and here-strings, remote overrides, git send-email, git
// missing from PATH.

// r5Found wants status found with a finding whose file holds name.
func r5Found(t *testing.T, dir, cmd, name string) {
	t.Helper()
	v := pubTextScan(t, dir, cmd)
	if v == nil || v.Status != "found" {
		t.Errorf("%q: verdict = %+v, want found", cmd, v)
		return
	}
	for _, f := range v.Findings {
		if strings.Contains(f.File, name) {
			return
		}
	}
	t.Errorf("%q: findings = %+v, want one in a file holding %q", cmd, v.Findings, name)
}

// r5PushRepo makes a repository with a bare remote origin that holds main,
// then one commit on main that origin does not hold, with message msg.
func r5PushRepo(t *testing.T, msg string) string {
	t.Helper()
	dir := publishTestRepo(t, map[string]string{"clean.txt": "plain\n"})
	bare := filepath.Join(t.TempDir(), "origin.git")
	publishGit(t, dir, "init", "-q", "--bare", bare)
	publishGit(t, dir, "remote", "add", "origin", bare)
	publishGit(t, dir, "push", "-q", "origin", "main")
	publishWrite(t, dir, "clean.txt", "plain\nmore\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", msg)
	return dir
}

// B-06 (P02): git push scans the messages of the commits it sends.
func TestPubR5PushMessage(t *testing.T) {
	publishTestBudget(t)
	dir := r5PushRepo(t, "fix\n\n"+pubStateKeyLine())
	r5Found(t, dir, "git push origin main", "(message)")
	r5Found(t, dir, "git push", "(message)")
	clean := r5PushRepo(t, "fix the parser\n\nA longer body.\n")
	r4Allowed(t, clean, "git push origin main")
	r4Allowed(t, clean, "git push")
}

// B-06 (V-P01): git commit -C, -c and --amend reuse a message.
func TestPubR5CommitReuse(t *testing.T) {
	publishTestBudget(t)
	dir := r5PushRepo(t, "fix\n\n"+pubStateKeyLine())
	r5Found(t, dir, "git commit --amend --no-edit", "(message)")
	r5Found(t, dir, "git commit -C HEAD --allow-empty", "(message)")
	r5Found(t, dir, "git commit --reuse-message=HEAD", "(message)")
	r5Found(t, dir, "git commit -c HEAD", "(message)")
	// F51: the message of git log on standard input.
	r5Found(t, dir, "git log -1 --pretty=%B | git commit --amend -F -", "(message)")
	clean := r5PushRepo(t, "fix the parser\n")
	r4Allowed(t, clean, "git commit --amend --no-edit")
	r4Allowed(t, clean, "git commit -C HEAD --allow-empty")
	r4Allowed(t, clean, "git log -1 --pretty=%B | git commit --amend -F -")
	// A new message replaces the old one: the old one is not read.
	r4Allowed(t, dir, "git commit --amend -m 'fix the parser'")
}

// B-06 (V-P02): gh pr create --fill sends the messages of the branch.
func TestPubR5PrFill(t *testing.T) {
	publishTestBudget(t)
	dir := r5PushRepo(t, "plain")
	publishGit(t, dir, "fetch", "-q", "origin")
	publishGit(t, dir, "checkout", "-q", "-b", "topic")
	publishWrite(t, dir, "clean.txt", "plain\nother\n")
	publishGit(t, dir, "commit", "-q", "-a", "-m", "topic\n\n"+pubStateKeyLine())
	r5Found(t, dir, "gh pr create --fill", "(message)")
	r5Found(t, dir, "gh pr create --fill-verbose --base main", "(message)")
	r5Found(t, dir, "gh pr create --fill-first", "(message)")
	clean := r5PushRepo(t, "plain")
	publishGit(t, clean, "checkout", "-q", "-b", "topic")
	publishWrite(t, clean, "clean.txt", "plain\nother\n")
	publishGit(t, clean, "commit", "-q", "-a", "-m", "add the other line")
	r4Allowed(t, clean, "gh pr create --fill")
	r4Allowed(t, clean, "gh pr create --fill --base main")
	r4Allowed(t, clean, "gh pr create --title t --body b")
}

// B-05 (P11, P12, P13): content on standard input from echo, printf and
// here-strings with command substitutions.
func TestPubR5StdinSubstitution(t *testing.T) {
	publishTestBudget(t)
	dir := t.TempDir()
	publishWrite(t, dir, "b.txt", pubStateKeyLine())
	publishWrite(t, dir, "c.txt", "plain\n")
	key := publishTestKey()
	for _, cmd := range []string{
		`echo "$(cat b.txt)" | gh gist create -`,
		`gh gist create - <<< "$(cat b.txt)"`,
		`printf '%s\n' "$(cat b.txt)" | gh gist create -`,
		"printf '%s%s' " + key[:4] + " " + key[4:] + " | gh gist create -",
		"printf '%s' " + key + " | gh gist create -",
	} {
		r4Blocked(t, dir, cmd)
		if v := pubTextScan(t, dir, cmd); v == nil || v.Status != "found" {
			t.Errorf("%q: verdict = %+v, want found", cmd, v)
		}
	}
	r4Ask(t, dir, `echo "$(curl -s https://example.invalid)" | gh gist create -`, "command substitution")
	r4Ask(t, dir, `gh gist create - <<< "$(./gen)"`, "command substitution")
	for _, cmd := range []string{
		`echo "$(cat c.txt)" | gh gist create -`,
		`gh gist create - <<< "$(cat c.txt)"`,
		"printf '%s\\n' hello | gh gist create -",
		`echo "$(date)" | gh gist create -`,
		"echo hello | gh gist create -",
	} {
		r4Allowed(t, dir, cmd)
	}
}

// B-07 (P06): git -c remote.NAME.pushurl sends to another repository: the
// commits origin holds count as not sent.
func TestPubR5RemoteOverride(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, map[string]string{"k.txt": pubStateKeyLine()})
	bare := filepath.Join(t.TempDir(), "origin.git")
	publishGit(t, dir, "init", "-q", "--bare", bare)
	publishGit(t, dir, "remote", "add", "origin", bare)
	publishGit(t, dir, "push", "-q", "origin", "main")
	other := filepath.Join(t.TempDir(), "other.git")
	r5Found(t, dir, "git -c remote.origin.pushurl="+other+" push origin main", "k.txt")
	r5Found(t, dir, "git -c url."+other+".pushInsteadOf="+bare+" push origin main", "k.txt")
	// Config that does not change the target: origin holds main.
	r4Allowed(t, dir, "git push origin main")
	r4Allowed(t, dir, "git -c user.name=me push origin main")
	r4Allowed(t, dir, "git -c push.default=current push origin main")
}

// B-14 (P25): git send-email mails patch files; revisions are not scanned.
func TestPubR5SendEmail(t *testing.T) {
	publishTestBudget(t)
	dir := r4CleanRepo(t)
	publishWrite(t, dir, "0001-k.patch", "Subject: x\n\n+"+pubStateKeyLine())
	publishWrite(t, dir, "0001-c.patch", "Subject: x\n\n+plain\n")
	r5Found(t, dir, "git send-email --to=a@example.invalid 0001-k.patch", "0001-k.patch")
	r4Ask(t, dir, "git send-email --to=a@example.invalid HEAD~1", "git send-email")
	r4Ask(t, dir, "git send-email --to=a@example.invalid .", "git send-email")
	r4Allowed(t, dir, "git send-email --to=a@example.invalid 0001-c.patch")
	r4Allowed(t, dir, "git send-email --dump-aliases")
	r4Allowed(t, dir, "git format-patch -1")
}

// B-19 (P45): git missing from PATH asks: nothing could be scanned.
func TestPubR5GitMissing(t *testing.T) {
	publishTestBudget(t)
	dir := r4Repo(t)
	empty := t.TempDir()
	t.Setenv("PATH", empty)
	r4Ask(t, dir, "git add -A", "git is not on PATH")
	r4Ask(t, dir, "git push", "git is not on PATH")
	if _, err := os.Stat(filepath.Join(empty, "git")); err == nil {
		t.Fatal("git in an empty directory")
	}
}
