//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// pubPushConfigRepo makes a repository whose main branch origin holds, a
// branch "other" with a commit adding a key that origin does not hold, and
// an annotated tag on main whose message holds a key. The user
// configuration is an empty file.
func pubPushConfigRepo(t *testing.T) (dir, global string) {
	t.Helper()
	global = filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	dir = publishTestRepo(t, map[string]string{"clean.txt": "plain\n"})
	bare := filepath.Join(t.TempDir(), "origin.git")
	publishGit(t, dir, "init", "-q", "--bare", bare)
	publishGit(t, dir, "remote", "add", "origin", bare)
	publishGit(t, dir, "push", "-q", "origin", "main")
	publishGit(t, dir, "branch", "other")
	publishGit(t, dir, "checkout", "-q", "other")
	publishWrite(t, dir, "k.txt", pubStateKeyLine())
	publishGit(t, dir, "add", "k.txt")
	publishGit(t, dir, "commit", "-q", "-m", "key")
	publishGit(t, dir, "checkout", "-q", "main")
	publishGit(t, dir, "tag", "-a", "v1", "-m", pubStateKeyLine())
	return dir, global
}

// A git push with no refspec sends what remote.NAME.push or
// push.default=matching names, not only the current branch.
func TestPubPushConfigRefs(t *testing.T) {
	publishTestBudget(t)
	dir, global := pubPushConfigRepo(t)
	r4Allowed(t, dir, "git push")
	r4Allowed(t, dir, "git push origin")
	r5Found(t, dir, "git -c push.default=matching push", "k.txt")
	r5Found(t, dir, "git -c remote.origin.push=refs/heads/*:refs/heads/* push origin", "k.txt")
	// A refspec on the command line wins over the settings.
	r4Allowed(t, dir, "git -c push.default=matching push origin main")

	publishGit(t, dir, "config", "push.default", "matching")
	r5Found(t, dir, "git push", "k.txt")
	r5Found(t, dir, "git push origin", "k.txt")
	r4Allowed(t, dir, "git push origin main")
	publishGit(t, dir, "config", "--unset", "push.default")

	publishGit(t, dir, "config", "remote.origin.push", "refs/heads/other:refs/heads/other")
	r5Found(t, dir, "git push", "k.txt")
	r4Allowed(t, dir, "git push origin main")
	publishGit(t, dir, "config", "--unset", "remote.origin.push")

	// The user configuration counts as git push reads it.
	if err := os.WriteFile(global, []byte("[push]\n\tdefault = matching\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r5Found(t, dir, "git push", "k.txt")
}

// git push --follow-tags, or push.followTags in any configuration, sends
// the annotated tags that point into the commits it sends: their messages
// are scanned.
func TestPubPushFollowTags(t *testing.T) {
	publishTestBudget(t)
	dir, global := pubPushConfigRepo(t)
	r4Allowed(t, dir, "git push origin main")
	r5Found(t, dir, "git push --follow-tags origin main", "refs/tags/v1")
	r5Found(t, dir, "git -c push.followTags=true push origin main", "refs/tags/v1")
	r4Allowed(t, dir, "git -c push.followTags=false push origin main")
	r4Allowed(t, dir, "git -c push.default=current push")

	publishGit(t, dir, "config", "push.followTags", "true")
	r5Found(t, dir, "git push origin main", "refs/tags/v1")
	publishGit(t, dir, "config", "push.followTags", "false")
	r4Allowed(t, dir, "git push origin main")
	publishGit(t, dir, "config", "--unset", "push.followTags")

	if err := os.WriteFile(global, []byte("[push]\n\tfollowTags = yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r5Found(t, dir, "git push origin main", "refs/tags/v1")
}

// git push --follow-tags also sends a tag whose commit only the remote's
// refs reach, and the remote's refs are not known: a tag on another branch
// is scanned too.
func TestPubPushFollowTagsAnyTag(t *testing.T) {
	publishTestBudget(t)
	dir, _ := pubPushConfigRepo(t)
	publishGit(t, dir, "tag", "-d", "v1")
	publishGit(t, dir, "tag", "-a", "v2", "-m", pubStateKeyLine(), "other")
	r4Allowed(t, dir, "git push origin main")
	r5Found(t, dir, "git push --follow-tags origin main", "refs/tags/v2")
	r5Found(t, dir, "git push --follow-tags origin other", "refs/tags/v2")
	r5Found(t, dir, "git -c push.default=matching -c push.followTags=true push", "refs/tags/v2")
}

// A refspec pattern sends every ref it matches: the commits of each and,
// for tags, their messages are scanned.
func TestPubPushRefPattern(t *testing.T) {
	publishTestBudget(t)
	dir, _ := pubPushConfigRepo(t)
	r5Found(t, dir, "git push origin 'refs/heads/*:refs/heads/*'", "k.txt")
	r5Found(t, dir, "git push origin '+refs/heads/o*:refs/heads/o*'", "k.txt")
	r5Found(t, dir, "git push origin 'refs/tags/*:refs/tags/*'", "refs/tags/v1")
	r5Found(t, dir, "git push origin '*:*'", "k.txt")
}
