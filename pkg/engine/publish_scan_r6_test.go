package engine

import (
	"slices"
	"strings"
	"testing"
)

// Round 6: a git command that moves HEAD, a branch, a tag or the index
// before a git commit or git push of the same command brings content in
// that the scan of the later step, run before the command, does not see.

// pubR6Summary prints the steps of cmd as "KIND[revs]{files}<paths>" joined
// by " ; ".
func pubR6Summary(cmd string) string {
	var parts []string
	for _, st := range ReadPublishCommand(cmd).Steps {
		p := st.Kind
		if len(st.SourceRevs) > 0 {
			p += "[" + strings.Join(st.SourceRevs, ",") + "]"
		}
		if len(st.Files) > 0 {
			p += "{" + strings.Join(st.Files, ",") + "}"
		}
		if len(st.Paths) > 0 {
			p += "<" + strings.Join(st.Paths, ",") + ">"
		}
		if st.PathsUnknown {
			p += "<?>"
		}
		if len(st.Unread) > 0 {
			p += "!"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " ; ")
}

func TestPubR6SourceSteps(t *testing.T) {
	for _, tc := range []struct{ cmd, want string }{
		// The revision a command brings in, before a push or a commit.
		{"git merge feat && git push", "git-revs[feat] ; git-push"},
		{"git merge -m 'msg' --no-ff feat && git push", "git-revs[feat] ; git-push"},
		{"git rebase --onto main old feat && git push -f", "git-revs[main,old,feat] ; git-push"},
		{"git cherry-pick a1..b2 && git push", "git-revs[a1,b2] ; git-push"},
		{"git reset --hard feat && git push", "git-revs[feat] ; git-push"},
		{"git checkout feat -- x.txt && git commit -m x", "git-revs[feat,x.txt] ; git-commit"},
		{"git checkout -b new feat && git push -u origin new", "git-revs[feat] ; git-push"},
		{"git switch -c new feat && git push -u origin new", "git-revs[feat] ; git-push"},
		{"git restore -s feat --staged x.txt && git commit -m x", "git-revs[feat,x.txt] ; git-commit"},
		{"git read-tree feat && git commit -m x", "git-revs[feat] ; git-commit"},
		{"git branch -f main feat && git push origin main", "git-revs[main,feat] ; git-push"},
		{"git branch new feat && git push origin new", "git-revs[new,feat] ; git-push"},
		{"git update-ref refs/heads/main feat && git push", "git-revs[refs/heads/main,feat] ; git-push"},
		{"git worktree add ../w feat && git -C ../w push origin HEAD", "git-revs[feat] ; git-push"},
		{"git pull . feat && git push", "git-revs[feat] ; git-push"},
		{"git fetch . +feat:main && git push origin main", "git-revs[feat] ; git-push"},
		{"git stash pop && git commit -am x", "git-revs[refs/stash] ; git-commit"},
		{"git stash apply stash@{1} && git commit -am x", "git-revs[stash@{1}] ; git-commit"},
		{"git merge $B && git push", "git-revs[--branches,--tags] ; git-push"},
		{"git tag v9 feat && git push origin v9", "git-revs[v9,feat] ; git-push"},
		{"git tag -a v9 -m note feat && git push origin v9", "git-tag[v9,feat] ; git-push"},
		{"sh -c 'git merge feat' && git push", "git-revs[feat] ; git-push"},
		{"git -c alias.m=merge m feat && git push", "git-revs[feat] ; git-push"},
		// The index, through plumbing and patches.
		{"git update-index --add cfg.txt && git commit -m x", "git-add<cfg.txt> ; git-commit"},
		{"git update-index --add -- cfg.txt", "git-add<cfg.txt>"},
		{"git update-index --replace --add a b", "git-add<a,b>"},
		{"git ls-files | git update-index --add --stdin", "git-add<?>"},
		{"git update-index --add --cacheinfo 100644,abc,x.txt && git commit -m x", "git-add! ; git-commit"},
		{"git apply --cached key.patch && git commit -m x", "git-patch{key.patch} ; git-commit"},
		{"git apply --index key.patch", "git-patch{key.patch}"},
		{"git apply key.patch && git commit -am x", "git-patch{key.patch} ; git-commit"},
		{"git apply < key.patch && git add -A", "git-patch{key.patch} ; git-add"},
		{"git am 0001.patch", "git-patch{0001.patch}"},
		// Nothing follows: nothing is published.
		{"git merge feat", ""},
		{"git checkout -b new feat", ""},
		{"git apply key.patch", ""},
		{"git stash pop", ""},
		{"git merge feat && git log --oneline", ""},
		{"git tag -a v9 -m note feat", "git-tag"},
		// What brings nothing in.
		{"git pull --rebase && git push", "git-push"},
		{"git pull origin main && git push", "git-push"},
		{"git fetch && git rebase origin/main && git push", "git-revs[origin/main] ; git-push"},
		{"git reset --soft HEAD~2 && git commit -m squash", "git-commit"},
		{"git rebase -i @~3 && git push -f", "git-push"},
		{"git checkout - && git push", "git-push"},
		{"git branch -D old && git push", "git-push"},
		{"git tag -d v1 && git push origin :v1", "git-push"},
		{"git stash && git pull && git stash pop && git push", "git-push"},
		{"git stash -u && git pull && git stash pop && git commit -am x", "git-commit"},
		{"git update-index --assume-unchanged cfg.txt && git commit -am x", "git-commit"},
		{"git update-index --chmod=+x run.sh && git commit -m x", "git-commit"},
		{"git update-index --refresh && git commit -am x", "git-commit"},
		{"git apply --check key.patch && git commit -am x", "git-commit"},
		{"git am --continue && git push", "git-push"},
		{"git merge --abort && git push", "git-push"},
	} {
		if got := pubR6Summary(tc.cmd); got != tc.want {
			t.Errorf("%q:\n got  %q\n want %q", tc.cmd, got, tc.want)
		}
	}
}

// A source step is dropped, and the revisions of a kept step cleared,
// when no other step follows: two source steps alone publish nothing.
func TestPubR6SourcesNeedALaterStep(t *testing.T) {
	steps := ReadPublishCommand("git checkout main && git merge feat").Steps
	if len(steps) != 0 {
		t.Fatalf("steps = %+v, want none", steps)
	}
	steps = ReadPublishCommand("git checkout main && git merge feat && git push").Steps
	var kinds []string
	for _, st := range steps {
		kinds = append(kinds, st.Kind)
	}
	if !slices.Equal(kinds, []string{"git-revs", "git-revs", "git-push"}) {
		t.Fatalf("kinds = %q", kinds)
	}
}
