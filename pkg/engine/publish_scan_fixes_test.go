package engine

import "testing"

// Commands a review found the reader lost or read in the wrong directory.
func TestPubXReviewFixes(t *testing.T) {
	all := pubXStep{K: "git-add", All: true}
	allDU := pubXStep{K: "git-add", All: true, DU: true}
	pubXRun(t, []pubXCase{
		// A quoted or variable value is still an assignment before the command.
		{`FOO="1" git add -A`, []pubXStep{all}, ""},
		{`FOO='a b' BAR=2 git add -A`, []pubXStep{all}, ""},
		{`FOO=$X git add -A`, []pubXStep{all}, ""},
		{`GIT_DIR="/x" git add -A`, []pubXStep{allDU}, ""},
		{`GIT_WORK_TREE=$W git add -A`, []pubXStep{allDU}, ""},
		{`GIT_DIR='/x' git push`, []pubXStep{{K: "git-push", DU: true}}, ""},
		{`TOKEN="x" gh gist create a.txt`, []pubXStep{{K: "gh", F: s("a.txt")}}, ""},
		// A quoted name that only looks like an assignment is the program.
		{`"FOO=1" git add -A`, nil, ""},
		{`1X=2 git add -A`, nil, ""},
		// Reserved words before the command.
		{"if git add -A; then git push; fi", []pubXStep{all, {K: "git-push"}}, ""},
		{"until git push; do sleep 1; done", []pubXStep{{K: "git-push"}}, ""},
		{"if x; then y; elif git add -A; then z; fi", []pubXStep{all}, ""},
		{"! { git add -A; }", []pubXStep{all}, ""},
		{"coproc P { git push; }", []pubXStep{{K: "git-push"}}, ""},
		{"'{' git add -A", nil, ""},
		{`"then" git add -A`, nil, ""},
		// cd after a reserved word may not run: the directory is unknown.
		{"if true; then cd repo && git add -A; fi", []pubXStep{allDU}, ""},
		{"! cd repo && git add -A", []pubXStep{allDU}, ""},
		// A wrapper that changes the directory.
		{"env --chdir sub git add -A", []pubXStep{allDU}, ""},
		{"sudo --chdir=sub git add -A", []pubXStep{allDU}, ""},
		{"sudo --chdir sub git add -A", []pubXStep{allDU}, ""},
		{"sudo -R /jail git add -A", []pubXStep{allDU}, ""},
		{"env -C sub gh gist create a.txt", []pubXStep{{K: "gh", F: s("a.txt"), DU: true}}, ""},
		{"env FOO=1 git add -A", []pubXStep{all}, ""},
		{"sudo -u me git add -A", []pubXStep{all}, ""},
		// An escaped ~ is a directory named ~.
		{`cd \~/x && git add -A`, []pubXStep{allDU}, ""},
		{`git -C "~" add -A`, []pubXStep{allDU}, ""},
		{"cd ~/x && git add -A", []pubXStep{{K: "git-add", All: true, D: s("~/x")}}, ""},
		// gh options before the verb.
		{"gh release --repo o/r create v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh release --repo=o/r upload v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh release -Ro/r upload v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh gist -R o/r create a.txt", []pubXStep{{K: "gh", F: s("a.txt")}}, ""},
		{"gh release -R", nil, ""},
		{"gh release -R o/r", nil, ""},
		{"gh release -R o/r list", nil, ""},
		// gh gist edit ID FILE.
		{"gh gist edit 123 a.txt", []pubXStep{{K: "gh", F: s("a.txt")}}, ""},
		{"gh gist edit 123 $F", []pubXStep{{K: "gh", Un: s(pubXVarFile)}}, ""},
		{"gh gist edit 123 -", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist edit 123", []pubXStep{{K: "gh"}}, ""},
	})
}

func TestIsPublishAssignment(t *testing.T) {
	for raw, want := range map[string]bool{
		"A=1": true, "_a9=": true, `A="x y"`: true, "A=$B": true,
		"=1": false, "9A=1": false, "A-B=1": false, "A": false, `"A=1"`: false, "": false,
	} {
		if got := isPublishAssignment(shellToken{kind: tokWord, raw: raw}); got != want {
			t.Errorf("isPublishAssignment(%q) = %v, want %v", raw, got, want)
		}
	}
}
