package engine

import (
	"testing"
	"time"
)

// Round 4 of ReadPublishCommand: commands run through other commands,
// variables, aliases, send-pack and subtree, substitutions, globs.

func TestPubR4NestedText(t *testing.T) {
	addAll := []pubXStep{{K: "git-add", All: true}}
	pubXRun(t, []pubXCase{
		{"bash -lc 'git add -A'", addAll, ""},
		{"bash --norc -c 'git add -A'", addAll, ""},
		{"busybox sh -c 'git add -A'", addAll, ""},
		{"trap 'git add -A' EXIT", addAll, ""},
		{"script -qc 'git add -A' /dev/null", addAll, ""},
		{"su -c 'git add -A' root", addAll, ""},
		{"runuser -u u -- sh -c 'git add -A'", addAll, ""},
		{"watch -n 1 git add -A", addAll, ""},
		{"sh <<< 'git add -A'", addAll, ""},
		{"echo 'git add -A' | sh", addAll, ""},
		{`printf 'git add -A\n' | sh -s`, addAll, ""},
		{`sh -c "sh -c 'git add -A'"`, addAll, ""},
		{"cd a && sh -c 'cd b && git add -A'", []pubXStep{{K: "git-add", D: s("a", "b"), All: true}}, ""},
		{"parallel git add ::: a b", []pubXStep{{K: "git-add", P: s("a", "b")}}, ""},
		{"parallel git add {} ::: a b", []pubXStep{{K: "git-add", PU: true}}, ""},
		{`find . -execdir git add {} \;`, []pubXStep{{K: "git-add", DU: true, PU: true}}, ""},
		{`find . -ok git push \;`, []pubXStep{{K: "git-push"}}, ""},
		// Not readable, with a publish verb in the command: unread.
		{"sh <(echo git push)", []pubXStep{{K: "unread", Un: s("commands sh reads from standard input")}}, ""},
		{`sh -c "$X" git push`, []pubXStep{{K: "unread", Un: s("a command that sh -c runs from text the scan cannot read")}}, ""},
		// Not readable, without one: nothing.
		{`sh -c "$X"`, nil, ""},
		{"curl x | sh", nil, ""},
		{"bash script.sh", nil, ""},
		{`python3 -c 'import os; os.system("git push")'`, []pubXStep{{K: "unread", Un: s("a git or gh command that inline program code runs")}}, ""},
		{"python3 -c 'print(1)'", nil, ""},
		{"python3 push.py", nil, ""},
	})
}

func TestPubR4VariablesAliases(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"x='git push'; $x", []pubXStep{{K: "git-push"}}, ""},
		{"g=git; $g push", []pubXStep{{K: "git-push"}}, ""},
		{"x=push; git $x", []pubXStep{{K: "git-push"}}, ""},
		{"x=a; x=b; git add $x", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"read x; git add $x", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"$CC -o x y.c", nil, ""},
		{"$EDITOR file", nil, ""},
		{"alias gp='git push'; gp", []pubXStep{{K: "git-push"}}, ""},
		{"alias g=git; g push", []pubXStep{{K: "git-push"}}, ""},
		{"function gp { git push; }; gp", []pubXStep{{K: "git-push"}}, ""},
		{"git -c alias.p=push p", []pubXStep{{K: "git-push"}}, ""},
		{"git -c alias.p='!git push' p", []pubXStep{{K: "git-push"}}, ""},
		{"git config alias.p push && git p", []pubXStep{{K: "git-push"}}, ""},
		{"git -C sub -c alias.p=push p", []pubXStep{{K: "git-push", D: s("sub")}}, ""},
		{"S=/tmp/x; git commit -q -F $S/msg.txt", []pubXStep{{K: "git-commit", F: s("/tmp/x/msg.txt")}}, ""},
		{"git add {a,b}.txt", []pubXStep{{K: "git-add", P: s("a.txt", "b.txt")}}, ""},
		{"git add ~+/t.txt", []pubXStep{{K: "git-add", P: s("./t.txt")}}, ""},
		{`git add "$PWD/t.txt"`, []pubXStep{{K: "git-add", P: s("./t.txt")}}, ""},
		{`git -C sub add "$PWD/t.txt"`, []pubXStep{{K: "git-add", D: s("sub"), PU: true}}, ""},
	})
	if got := ReadPublishCommand("git p").Steps; len(got) != 1 || got[0].Kind != "git-alias" || got[0].Alias != "p" {
		t.Errorf("git p: %+v, want a git-alias step", got)
	}
	if got := ReadPublishCommand("git status").Steps; len(got) != 0 {
		t.Errorf("git status: %+v, want none", got)
	}
}

func TestPubR4PushForms(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"git send-pack https://x/r.git main", []pubXStep{{K: "git-push", R: s("main"), Rem: "https://x/r.git", RU: true}}, ""},
		{"git send-pack --all ../r", []pubXStep{{K: "git-push", RO: s("--branches"), Rem: "../r", RU: true}}, ""},
		{"git subtree push --prefix=p origin main", []pubXStep{{K: "git-push", Rem: "origin"}}, ""},
		{"git subtree split --prefix=p", nil, ""},
	})
}

func TestPubR4Content(t *testing.T) {
	cases := []struct {
		cmd           string
		files, globs  []string
		diffs, unread int
	}{
		{`gh pr create -t t --body "$(cat f.txt)"`, []string{"f.txt"}, nil, 0, 0},
		{`gh pr create -t t --body "$(< f.txt)"`, []string{"f.txt"}, nil, 0, 0},
		{"gh pr create -t t --body \"`cat f.txt`\"", []string{"f.txt"}, nil, 0, 0},
		{`gh pr create -t t --body "$(git diff --cached)"`, nil, nil, 1, 0},
		{`gh pr create -t t --body "$(date) $(git rev-parse HEAD)"`, nil, nil, 0, 0},
		{"gh pr create -t t --body \"$(cat <<'EOF'\nx\nEOF\n)\"", nil, nil, 0, 0},
		{`gh pr create -t t --body "$(curl -s x)"`, nil, nil, 0, 1},
		{"git diff | gh gist create -", nil, nil, 1, 0},
		{"git show :t.txt | gh gist create -", nil, nil, 0, 1},
		{"gh release create v1 *.txt", nil, []string{"*.txt"}, 0, 0},
		{"gh release upload v1 ./*", nil, []string{"./*"}, 0, 0},
		{"gh gist create '*.txt'", []string{"*.txt"}, nil, 0, 0},
		{"gh gist create {a,b}.txt", []string{"a.txt", "b.txt"}, nil, 0, 0},
	}
	for _, tc := range cases {
		steps := ReadPublishCommand(tc.cmd).Steps
		if len(steps) != 1 {
			t.Errorf("%q: %d steps, want 1", tc.cmd, len(steps))
			continue
		}
		st := steps[0]
		if !equalStrings(st.Files, tc.files) || !equalStrings(st.Globs, tc.globs) || len(st.Diffs) != tc.diffs || len(st.Unread) != tc.unread {
			t.Errorf("%q: files %q globs %q diffs %d unread %q", tc.cmd, st.Files, st.Globs, len(st.Diffs), st.Unread)
		}
	}
	if st := ReadPublishCommand("git diff > p && gh gist create p").Steps; len(st) != 1 || !st[0].MaybeCreated {
		t.Errorf("maybe created: %+v", st)
	}
	if st := ReadPublishCommand("gh variable set X --body ghp_x").Steps; len(st) != 0 {
		t.Errorf("gh words without a key: %+v", st)
	}
}

// The word gh in a search pattern or a sentence, and the arguments passed
// to a script file, are not hidden publish content.
func TestPubR5OrdinaryCommandsNotHidden(t *testing.T) {
	for _, cmd := range []string{
		`G(){ bash /tmp/cto-gh.sh "$@" 2>&1 | grep -v -E 'hint|gh event|warning'; }; G api repos/o/r/pulls`,
		`bash run.sh "$TARGET" | grep -v 'gh event'`,
		`python3 -c "print('see gh docs')"`,
		`echo "install gh first" && sh setup.sh $ARGS`,
	} {
		if steps := ReadPublishCommand(cmd).Steps; len(steps) != 0 {
			t.Errorf("%q: steps %+v, want none", cmd, steps)
		}
	}
	for _, cmd := range []string{
		`python3 -c "import os; os.system('gh issue create -t t -b b')"`,
		`python3 -c "import subprocess; subprocess.run(['gh', 'pr', 'create', '-t', 't'])"`,
		`node -e "require('child_process').execSync('gh gist create f.txt')"`,
	} {
		steps := ReadPublishCommand(cmd).Steps
		if len(steps) != 1 || len(steps[0].Unread) == 0 {
			t.Errorf("%q: steps %+v, want one unread step", cmd, steps)
		}
	}
}

// An alias that runs itself several times is read within pubMaxReads, not
// in time exponential in the nesting depth.
func TestPubR4ReadBudget(t *testing.T) {
	for _, c := range []string{
		"alias a='a;a;a;a;a;a;a;a'; a",
		"alias a='a;a;a;a;a;a;a;a;git push'; a",
		"git -c alias.a='!git a;git a;git a;git a;git a' a",
	} {
		start := time.Now()
		ReadPublishCommand(c)
		if d := time.Since(start); d > time.Second {
			t.Errorf("%q took %v", c, d)
		}
	}
	steps := ReadPublishCommand("alias a='a;a;a;a;a;a;a;a;git push'; a").Steps
	unread := false
	for _, st := range steps {
		unread = unread || st.Kind == "unread"
	}
	if !unread {
		t.Errorf("over the read budget with git push: no unread step in %d steps", len(steps))
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
