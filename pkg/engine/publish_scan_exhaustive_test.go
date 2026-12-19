package engine

import (
	"encoding/json"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Exhaustive tests of publish_scan.go and resolveFlatPrefix. Synthetic keys
// are built at run time from a fixed pseudo-random sequence, so no file
// holds a whole key.

// Unread notes, as publish_scan.go writes them.
const (
	pubXVarPath  = "a path built from a variable"
	pubXVarFile  = "a file name built from a variable"
	pubXStdin    = "content from standard input"
	pubXXargs    = "operands from xargs"
	pubXSpecFile = "pathspecs from a file"
	pubXVarRef   = "a refspec built from a variable"
	pubXSubmods  = "the submodule commits of git push --recurse-submodules"
)

func pubXPushAll(opt string) string {
	return "git push " + opt + " (only HEAD and the named refs are scanned)"
}

// pubXStep is PublishStep with empty slices read as nil.
type pubXStep struct {
	K        string
	D, P, F  []string
	All, Upd bool
	Force    bool
	R        []string
	DU       bool
	Un       []string
	// PU is PathsUnknown.
	PU bool
	// Alt are the other directory lists, T the texts as "NAME=TEXT", RO
	// the rev-list options, Rem the push remote and RU RemoteUnknown.
	Alt [][]string
	T   []string
	RO  []string
	Rem string
	RU  bool
}

func pubXNorm(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func pubXSteps(cmd string) []pubXStep {
	var out []pubXStep
	for _, s := range ReadPublishCommand(cmd).Steps {
		var alt [][]string
		for _, a := range s.AltDirs {
			alt = append(alt, pubXNorm(a))
		}
		var texts []string
		for _, t := range s.Texts {
			texts = append(texts, t.Name+"="+t.Text)
		}
		out = append(out, pubXStep{
			K: s.Kind, D: pubXNorm(s.Dirs), P: pubXNorm(s.Paths), F: pubXNorm(s.Files),
			All: s.All, Upd: s.Update, Force: s.Force, R: pubXNorm(s.Revs), DU: s.DirUnknown, Un: pubXNorm(s.Unread), PU: s.PathsUnknown,
			Alt: alt, T: texts, RO: pubXNorm(s.RevOptions), Rem: s.Remote, RU: s.RemoteUnknown,
		})
	}
	return out
}

type pubXCase struct {
	cmd  string
	want []pubXStep
	// bug, when set, names a defect: the row asserts the correct behaviour
	// and is skipped so the suite stays green.
	bug string
}

// pubXGot returns the steps of cmd. When no step of want sets Alt, T, RO,
// Rem or RU, those fields are cleared: rows written before the fields
// existed assert only the others.
func pubXGot(cmd string, want []pubXStep) []pubXStep {
	got := pubXSteps(cmd)
	for _, w := range want {
		if w.Alt != nil || w.T != nil || w.RO != nil || w.Rem != "" || w.RU {
			return got
		}
	}
	for i := range got {
		got[i].Alt, got[i].T, got[i].RO, got[i].Rem, got[i].RU = nil, nil, nil, "", false
	}
	return got
}

func pubXRun(t *testing.T, cases []pubXCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			if tc.bug != "" {
				got := pubXGot(tc.cmd, tc.want)
				if reflect.DeepEqual(got, tc.want) {
					t.Fatalf("marked BUG but now correct, remove the bug field: %s", tc.bug)
				}
				t.Skip("BUG: " + tc.bug)
			}
			if got := pubXGot(tc.cmd, tc.want); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("\n got  %+v\n want %+v", got, tc.want)
			}
		})
	}
}

func s(v ...string) []string { return v }

func TestPubXGitAdd(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"git add --all", []pubXStep{{K: "git-add", All: true}}, ""},
		{"git add --no-ignore-removal .", []pubXStep{{K: "git-add", All: true, P: s(".")}}, ""},
		{"git add -u", []pubXStep{{K: "git-add", Upd: true}}, ""},
		{"git add --update src", []pubXStep{{K: "git-add", Upd: true, P: s("src")}}, ""},
		{"git add -f build/out.txt", []pubXStep{{K: "git-add", Force: true, P: s("build/out.txt")}}, ""},
		{"git add --force x", []pubXStep{{K: "git-add", Force: true, P: s("x")}}, ""},
		{"git add -fA", []pubXStep{{K: "git-add", All: true, Force: true}}, ""},
		{"git add -Af", []pubXStep{{K: "git-add", All: true, Force: true}}, ""},
		{"git add -A -u -f", []pubXStep{{K: "git-add", All: true, Upd: true, Force: true}}, ""},
		{"git add --pathspec-from-file=list.txt", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"git add --pathspec-from-file list.txt", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"git add --chmod=+x run.sh", []pubXStep{{K: "git-add", P: s("run.sh")}}, ""},
		// --chmod takes the next word: +x is its value, not a path.
		{"git add --chmod +x run.sh", []pubXStep{{K: "git-add", P: s("run.sh")}}, ""},
		{"git add --chmod", []pubXStep{{K: "git-add"}}, ""},
		{"git add -- -dash.txt --also", []pubXStep{{K: "git-add", P: s("-dash.txt", "--also")}}, ""},
		{"git add -- a.txt", []pubXStep{{K: "git-add", P: s("a.txt")}}, ""},
		{"git add -v -n .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git add - x", []pubXStep{{K: "git-add", P: s("-", "x")}}, ""},
		{"git stage -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"git stage a b", []pubXStep{{K: "git-add", P: s("a", "b")}}, ""},
		{"git add ''", []pubXStep{{K: "git-add"}}, ""},
		{"git add ~/x", []pubXStep{{K: "git-add", P: s("~/x")}}, ""},
		{"git add *.txt", []pubXStep{{K: "git-add", P: s("*.txt")}}, ""},
		{"git add src/**/*.go", []pubXStep{{K: "git-add", P: s("src/**/*.go")}}, ""},
		{"git add $F", []pubXStep{{K: "git-add", PU: true}}, ""},
		{`git add "$F" lit`, []pubXStep{{K: "git-add", P: s("lit"), PU: true}}, ""},
		{"git add $(cat list)", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"git add `ls`", []pubXStep{{K: "git-add", PU: true}}, ""},
		{`git add ./"$(echo x)"`, []pubXStep{{K: "git-add", PU: true}}, ""},
		// ANSI-C quoting is read as an expansion: conservative, the path is Unread.
		{`git add $'x\ty.txt'`, []pubXStep{{K: "git-add", PU: true}}, ""},
		{`git add 'a b.txt' "c d.txt" e\ f.txt`, []pubXStep{{K: "git-add", P: s("a b.txt", "c d.txt", "e f.txt")}}, ""},
	})
}

func TestPubXGitCommit(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"git commit", []pubXStep{{K: "git-commit"}}, ""},
		{"git commit -a", []pubXStep{{K: "git-commit", All: true}}, ""},
		{"git commit --all -m x", []pubXStep{{K: "git-commit", All: true}}, ""},
		{"git commit -m 'add -A' -a", []pubXStep{{K: "git-commit", All: true}}, ""},
		{"git commit -am msg", []pubXStep{{K: "git-commit", All: true}}, ""},
		{"git commit -mmsg x.go", []pubXStep{{K: "git-commit", P: s("x.go")}}, ""},
		{"git commit --message hi x.go", []pubXStep{{K: "git-commit", P: s("x.go")}}, ""},
		{"git commit -F notes.txt src/", []pubXStep{{K: "git-commit", F: s("notes.txt"), P: s("src/")}}, ""},
		{"git commit -Fnotes.txt", []pubXStep{{K: "git-commit", F: s("notes.txt")}}, ""},
		{"git commit --file=msg.txt", []pubXStep{{K: "git-commit", F: s("msg.txt")}}, ""},
		{"git commit --file msg.txt", []pubXStep{{K: "git-commit", F: s("msg.txt")}}, ""},
		{"git commit -F -", []pubXStep{{K: "git-commit", Un: s(pubXStdin)}}, ""},
		{"git commit -F $MSG", []pubXStep{{K: "git-commit", Un: s(pubXVarFile)}}, ""},
		{"git commit -F", []pubXStep{{K: "git-commit"}}, ""},
		{"git commit -F ''", []pubXStep{{K: "git-commit"}}, ""},
		{"git commit -C HEAD", []pubXStep{{K: "git-commit"}}, ""},
		{"git commit -c HEAD", []pubXStep{{K: "git-commit"}}, ""},
		{"git commit -t tmpl.txt", []pubXStep{{K: "git-commit"}}, ""},
		// -S takes only an attached key id: the next word is a path.
		{"git commit -S file.txt", []pubXStep{{K: "git-commit", P: s("file.txt")}}, ""},
		{"git commit -Skey file.txt", []pubXStep{{K: "git-commit", P: s("file.txt")}}, ""},
		{"git commit -uno a.txt", []pubXStep{{K: "git-commit", P: s("a.txt")}}, ""},
		{"git commit -u a.txt", []pubXStep{{K: "git-commit", P: s("a.txt")}}, ""},
		{"git commit --fixup HEAD~1 b.txt", []pubXStep{{K: "git-commit", P: s("b.txt")}}, ""},
		{"git commit --fixup=amend:HEAD", []pubXStep{{K: "git-commit"}}, ""},
		{"git commit --author 'A <a@b>' --date now --trailer k=v c.txt", []pubXStep{{K: "git-commit", P: s("c.txt")}}, ""},
		{"git commit --pathspec-from-file=f", []pubXStep{{K: "git-commit", Un: s(pubXSpecFile)}}, ""},
		{"git commit --pathspec-from-file f", []pubXStep{{K: "git-commit", Un: s(pubXSpecFile)}}, ""},
		{"git commit -m x -- a.txt b.txt", []pubXStep{{K: "git-commit", P: s("a.txt", "b.txt")}}, ""},
		{"git commit -m x $F", []pubXStep{{K: "git-commit", Un: s(pubXVarPath)}}, ""},
		{`git commit -a -m "x; git add -A"`, []pubXStep{{K: "git-commit", All: true}}, ""},
		// An unbalanced quote runs to the end of the text.
		{`git commit -m "x`, []pubXStep{{K: "git-commit"}}, ""},
	})
}

func TestPubXGitPush(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"git push", []pubXStep{{K: "git-push"}}, ""},
		{"git push origin", []pubXStep{{K: "git-push"}}, ""},
		{"git push origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push origin HEAD", []pubXStep{{K: "git-push", R: s("HEAD")}}, ""},
		{"git push origin main:refs/heads/main HEAD~1:other", []pubXStep{{K: "git-push", R: s("main", "HEAD~1")}}, ""},
		{"git push origin +feat:refs/heads/feat", []pubXStep{{K: "git-push", R: s("feat")}}, ""},
		{"git push origin +main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push origin :old", []pubXStep{{K: "git-push"}}, ""},
		{"git push origin +:old", []pubXStep{{K: "git-push"}}, ""},
		{"git push origin -- main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push origin -- -odd", []pubXStep{{K: "git-push"}}, ""},
		// A refspec built from a variable may name any local branch or tag:
		// all of them are scanned.
		{"git push origin $BRANCH", []pubXStep{{K: "git-push", RO: s("--branches", "--tags"), Rem: "origin"}}, ""},
		{"git push origin '+$X'", []pubXStep{{K: "git-push", R: s("$X")}}, ""},
		{"git push $REMOTE main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		// "tag v1" is git's short form of refs/tags/v1.
		{"git push origin tag v1", []pubXStep{{K: "git-push", R: s("refs/tags/v1"), Rem: "origin"}}, ""},
		{"git push origin tag v1 main", []pubXStep{{K: "git-push", R: s("refs/tags/v1", "main"), Rem: "origin"}}, ""},
		{"git push origin tag $T", []pubXStep{{K: "git-push", RO: s("--tags"), Rem: "origin"}}, ""},
		{"git push origin tag", []pubXStep{{K: "git-push", R: s("tag"), Rem: "origin"}}, ""},
		{"git push origin --delete feat", []pubXStep{{K: "git-push", R: s("feat")}}, ""},
		{"git push -f origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push --force-with-lease origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push -u origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push --all", []pubXStep{{K: "git-push", RO: s("--branches")}}, ""},
		{"git push --mirror", []pubXStep{{K: "git-push", RO: s("--all")}}, ""},
		{"git push --tags origin", []pubXStep{{K: "git-push", RO: s("--tags"), Rem: "origin"}}, ""},
		{"git push --all --tags", []pubXStep{{K: "git-push", RO: s("--branches", "--tags")}}, ""},
		{"git push --branches", []pubXStep{{K: "git-push", RO: s("--branches")}}, ""},
		// The remote: a name, or unknown for a URL, a path or a variable.
		{"git push upstream main", []pubXStep{{K: "git-push", R: s("main"), Rem: "upstream"}}, ""},
		{"git push https://github.com/o/r main", []pubXStep{{K: "git-push", R: s("main"), Rem: "https://github.com/o/r", RU: true}}, ""},
		{"git push git@github.com:o/r.git", []pubXStep{{K: "git-push", Rem: "git@github.com:o/r.git", RU: true}}, ""},
		{"git push ../mirror", []pubXStep{{K: "git-push", Rem: "../mirror", RU: true}}, ""},
		{"git push $REMOTE", []pubXStep{{K: "git-push", RU: true}}, ""},
		{"git push --repo=fork", []pubXStep{{K: "git-push", Rem: "fork"}}, ""},
		{"git push -o ci.skip origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push -oci.skip origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push --push-option x origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		// --repo consumes origin; main is then the repository operand.
		{"git push --repo origin main", []pubXStep{{K: "git-push"}}, ""},
		{"git push --receive-pack /x --exec /y origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push --recurse-submodules=check", []pubXStep{{K: "git-push"}}, ""},
		{"git push --recurse-submodules=no", []pubXStep{{K: "git-push"}}, ""},
		{"git push --recurse-submodules=on-demand", []pubXStep{{K: "git-push", Un: s(pubXSubmods)}}, ""},
		{"git push --recurse-submodules=only", []pubXStep{{K: "git-push", Un: s(pubXSubmods)}}, ""},
		{"git push --recurse-submodules=$M", []pubXStep{{K: "git-push", Un: s(pubXSubmods)}}, ""},
		{"git push --recurse-submodules check origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push --recurse-submodules no origin main", []pubXStep{{K: "git-push", R: s("main")}}, ""},
		{"git push --recurse-submodules on-demand origin main", []pubXStep{{K: "git-push", R: s("main"), Un: s(pubXSubmods)}}, ""},
		{"git push --recurse-submodules", []pubXStep{{K: "git-push", Un: s(pubXSubmods)}}, ""},
		{"git push --no-recurse-submodules", []pubXStep{{K: "git-push"}}, ""},
	})
}

func TestPubXGitGlobalOptions(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"git -C sub add .", []pubXStep{{K: "git-add", D: s("sub"), P: s(".")}}, ""},
		{"git -C a -C b add .", []pubXStep{{K: "git-add", D: s("a", "b"), P: s(".")}}, ""},
		{"git -C /abs push", []pubXStep{{K: "git-push", D: s("/abs")}}, ""},
		{"git -C ~ add .", []pubXStep{{K: "git-add", D: s("~"), P: s(".")}}, ""},
		{"git -C ~/r add .", []pubXStep{{K: "git-add", D: s("~/r"), P: s(".")}}, ""},
		{"git -C ~bob/repo add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git -C $D add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{`git -C "" add .`, []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git -C", nil, ""},
		{"git -c user.name=x commit -m m", []pubXStep{{K: "git-commit"}}, ""},
		{"git -c core.worktree=/x add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git -c Core.WorkTree=/x add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git -c", nil, ""},
		{"git --git-dir .git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git --git-dir=.git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git --work-tree=/w add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git --work-tree /w add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git --namespace ns push", []pubXStep{{K: "git-push"}}, ""},
		{"git --config-env a=B add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git --super-prefix p/ add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		// Every option of git that takes the next word as its value.
		{"git --attr-source HEAD add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"git --attr-source HEAD commit -am K", []pubXStep{{K: "git-commit", All: true, T: s("-m=K")}}, ""},
		{"git --attr-source HEAD push origin main", []pubXStep{{K: "git-push", R: s("main"), Rem: "origin"}}, ""},
		{"git --attr-source=HEAD add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git --namespace ns add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git --config-env core.worktree=W add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git --exec-path=/x add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git --no-lazy-fetch --no-advice --literal-pathspecs add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		// An option this reader does not know: the subcommand is still found.
		{"git --future-opt add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"git --future-opt val add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"git --future-opt val push", []pubXStep{{K: "git-push"}}, ""},
		{"git -Z val commit -m K", []pubXStep{{K: "git-commit", T: s("-m=K")}}, ""},
		{"git --no-pager -p commit -m x", []pubXStep{{K: "git-commit"}}, ""},
		{"git --bare add .", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		{"git $SUB -A", []pubXStep{{K: "unread", Un: s("a git subcommand built from a variable or a substitution")}}, ""},
		{"git", nil, ""},
		{"git status", nil, ""},
		{"git diff --cached", nil, ""},
		{"git log -p", nil, ""},
		{"git fetch && git pull && git log", nil, ""},
		{"git tag v1", nil, ""},
		{"git tag -d v1", nil, ""},
		{"git tag -l", nil, ""},
		{"git tag -a v1 -m K", []pubXStep{{K: "git-tag", T: s("-m=K")}}, ""},
		{"git tag -a v1 -F msg.txt", []pubXStep{{K: "git-tag", F: s("msg.txt")}}, ""},
		{"git tag -s v1 --message=K", []pubXStep{{K: "git-tag", T: s("--message=K")}}, ""},
		{"git tag -a v1 -F -", []pubXStep{{K: "git-tag", Un: s(pubXStdin)}}, ""},
		{"git notes add -m K", []pubXStep{{K: "git-tag", T: s("-m=K")}}, ""},
		{"git notes --ref=x append -F n.txt", []pubXStep{{K: "git-tag", F: s("n.txt")}}, ""},
		{"git notes show", nil, ""},
		{"\\git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"/usr/bin/git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"'git' add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{`"$(which git)" add -A`, []pubXStep{{K: "unread", Un: s("a command whose name is built from a variable or a substitution")}}, ""},
	})
}

func TestPubXGh(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"gh gist create a.txt b.txt", []pubXStep{{K: "gh", F: s("a.txt", "b.txt")}}, ""},
		{"gh gist create notes.md -d 'my notes'", []pubXStep{{K: "gh", F: s("notes.md")}}, ""},
		{"gh gist create -f name.txt -d desc --public a.txt", []pubXStep{{K: "gh", F: s("a.txt")}}, ""},
		{"gh gist create --filename=n -d d", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist create", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist create -", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist create a.txt -", []pubXStep{{K: "gh", F: s("a.txt"), Un: s(pubXStdin)}}, ""},
		{`gh gist create "$F"`, []pubXStep{{K: "gh", Un: s(pubXVarFile)}}, ""},
		{"gh gist new a.txt", []pubXStep{{K: "gh", F: s("a.txt")}}, ""},
		{"gh gist create a.txt < b.txt", []pubXStep{{K: "gh", F: s("a.txt")}}, ""},
		// Standard input the command text shows is read as text or as a file.
		{"gh gist create - <<< text", []pubXStep{{K: "gh", T: s("standard input=text")}}, ""},
		{"gh gist create - <<EOF\nbody\nEOF", []pubXStep{{K: "gh", T: s("standard input=body\n")}}, ""},
		{"gh gist create < .netrc", []pubXStep{{K: "gh", F: s(".netrc")}}, ""},
		{"<k.pem gh gist create -", []pubXStep{{K: "gh", F: s("k.pem")}}, ""},
		{"cat k.pem | gh gist create", []pubXStep{{K: "gh", F: s("k.pem")}}, ""},
		{"cat < k.pem | gh gist create -", []pubXStep{{K: "gh", F: s("k.pem")}}, ""},
		{"echo $X | gh gist create", []pubXStep{{K: "gh", T: s("standard input=$X")}}, ""},
		{"printenv | gh gist create", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist create 2<x", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist create <(cat x)", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh gist edit 123 -a x.txt --add y.txt", []pubXStep{{K: "gh", F: s("x.txt", "y.txt")}}, ""},
		{"gh gist edit 123 -ax.txt", []pubXStep{{K: "gh", F: s("x.txt")}}, ""},
		{"gh gist edit 123 --add=$F", []pubXStep{{K: "gh", Un: s(pubXVarFile)}}, ""},
		{"gh gist edit 123 -a", []pubXStep{{K: "gh"}}, ""},
		{"gh gist edit 123 -f x.txt", []pubXStep{{K: "gh"}}, ""},
		{"gh gist edit 123 -d desc -r old.txt", []pubXStep{{K: "gh", T: s("-d=desc")}}, ""},
		{"gh gist edit 123 --filename hello.py hello.py", []pubXStep{{K: "gh", F: s("hello.py")}}, ""},
		{"gh gist list", nil, ""},
		{"gh gist view 123", nil, ""},
		{"gh gist", nil, ""},
		{"gh release create v1 dist/app.tgz 'dist/b.zip#Label' -F CHANGES.md", []pubXStep{{K: "gh", F: s("CHANGES.md", "dist/app.tgz", "dist/b.zip")}}, ""},
		{"gh release create v1 a.bin --notes-file N.md", []pubXStep{{K: "gh", F: s("N.md", "a.bin")}}, ""},
		{"gh release create v1 --notes-file=N.md", []pubXStep{{K: "gh", F: s("N.md")}}, ""},
		{"gh release create v1 --notes-file -", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh release create v1 -F - a.bin", []pubXStep{{K: "gh", F: s("a.bin"), Un: s(pubXStdin)}}, ""},
		{"gh release create v1 a.bin#L --notes-file=$N", []pubXStep{{K: "gh", F: s("a.bin"), Un: s(pubXVarFile)}}, ""},
		{`gh release create v1 -n "notes" -t T --target main a.bin`, []pubXStep{{K: "gh", F: s("a.bin"), T: s("-n=notes", "-t=T")}}, ""},
		{"gh release -R o/r create v1 --notes K", []pubXStep{{K: "gh", T: s("--notes=K")}}, ""},
		{"gh release --repo=o/r create v1 -nK", []pubXStep{{K: "gh", T: s("-n=K")}}, ""},
		{"gh release -Ro/r edit v1 --notes=K", []pubXStep{{K: "gh", T: s("--notes=K")}}, ""},
		{"gh release create v1", []pubXStep{{K: "gh"}}, ""},
		{"gh release new v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh release upload v1 a.bin b.bin --clobber", []pubXStep{{K: "gh", F: s("a.bin", "b.bin")}}, ""},
		{"gh release upload --repo o/r v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh release upload -R o/r v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh release upload v1 '#x'", []pubXStep{{K: "gh", F: s("#x")}}, ""},
		{"gh release upload v1 $F", []pubXStep{{K: "gh", Un: s(pubXVarFile)}}, ""},
		{"gh release -R o/r upload v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh release edit v1 --notes-file N.md extra", []pubXStep{{K: "gh", F: s("N.md")}}, ""},
		{"gh release edit v1 --notes x", []pubXStep{{K: "gh", T: s("--notes=x")}}, ""},
		{"gh release delete v1", nil, ""},
		{"gh release list", nil, ""},
		{"gh api repos/o/r/contents/x --input body.json", []pubXStep{{K: "gh", F: s("body.json")}}, ""},
		{"gh api x --input=b.json", []pubXStep{{K: "gh", F: s("b.json")}}, ""},
		{"gh api x --input -", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh api x --input", nil, ""},
		{"gh api -X POST x --input body.json -H 'Accept: x'", []pubXStep{{K: "gh", F: s("body.json")}}, ""},
		{"gh api x -F k=@f.txt -F j=@g.txt", []pubXStep{{K: "gh", F: s("f.txt", "g.txt")}}, ""},
		{"gh api x -Fk=@f.txt", []pubXStep{{K: "gh", F: s("f.txt")}}, ""},
		{"gh api x -F k=@-", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh api x -F k=@$F", []pubXStep{{K: "gh", Un: s(pubXVarFile)}}, ""},
		{"gh api x --field k=@f", []pubXStep{{K: "gh", F: s("f")}}, ""},
		{"gh api x --field=k=@f", []pubXStep{{K: "gh", F: s("f")}}, ""},
		{"gh api graphql -F query=@q.graphql", []pubXStep{{K: "gh", F: s("q.graphql")}}, ""},
		{"gh api x -F a=b=@c", []pubXStep{{K: "gh", F: s("c")}}, ""},
		{"gh api x -F", nil, ""},
		// Field values are text the request sends.
		{"gh api x -F n=1", []pubXStep{{K: "gh", T: s("-F=1")}}, ""},
		{"gh api x -f k=v", []pubXStep{{K: "gh", T: s("-f=v")}}, ""},
		{"gh api x -f k=@f", []pubXStep{{K: "gh", T: s("-f=@f")}}, ""}, // -f sends the text "@f", not a file
		{"gh api x --raw-field k=@f", []pubXStep{{K: "gh", T: s("--raw-field=@f")}}, ""},
		{"gh api x -f body=\"$(cat k)\"", []pubXStep{{K: "gh", F: s("k"), T: s("-f=body=\"$(cat k)\"")}}, ""},
		{"gh api user", nil, ""},
		{"gh api user --jq .login -q .x -t '{{.}}' --hostname h --cache 1h -p p", nil, ""},
		// gh issue and gh pr: body files, attachments and inline text.
		{"gh pr create --body-file b.md", []pubXStep{{K: "gh", F: s("b.md")}}, ""},
		{"gh issue create --body-file b.md", []pubXStep{{K: "gh", F: s("b.md")}}, ""},
		{"gh issue comment 1 -F b.md", []pubXStep{{K: "gh", F: s("b.md")}}, ""},
		{"gh issue comment 1 -F -", []pubXStep{{K: "gh", Un: s(pubXStdin)}}, ""},
		{"gh pr comment 2 --body-file=b.md", []pubXStep{{K: "gh", F: s("b.md")}}, ""},
		{"gh pr review 2 -c -F r.md", []pubXStep{{K: "gh", F: s("r.md")}}, ""},
		{"gh pr edit 2 -F r.md", []pubXStep{{K: "gh", F: s("r.md")}}, ""},
		{"gh issue edit 3 --body-file r.md", []pubXStep{{K: "gh", F: s("r.md")}}, ""},
		{"gh issue create --attach 'k.pem#key'", []pubXStep{{K: "gh", F: s("k.pem")}}, ""},
		{"gh pr create -T tpl.md", []pubXStep{{K: "gh", F: s("tpl.md")}}, ""},
		{"gh pr create --title t --body \"plain text\"", []pubXStep{{K: "gh", T: s("--title=t", "--body=plain text")}}, ""},
		{"gh issue comment 5 --body ok", []pubXStep{{K: "gh", T: s("--body=ok")}}, ""},
		{"gh issue comment 5 -bK", []pubXStep{{K: "gh", T: s("-b=K")}}, ""},
		{"gh pr merge 5 -s --body K", []pubXStep{{K: "gh", T: s("--body=K")}}, ""},
		{"gh issue close 5 -c K", []pubXStep{{K: "gh", T: s("-c=K")}}, ""},
		{"gh repo create r -d K", []pubXStep{{K: "gh", T: s("-d=K")}}, ""},
		{"gh repo edit --description=K", []pubXStep{{K: "gh", T: s("--description=K")}}, ""},
		{"gh label create bug -d K", []pubXStep{{K: "gh", T: s("-d=K")}}, ""},
		{"gh pr create --body \"$(cat <<'EOF'\nK\nEOF\n)\"", []pubXStep{{K: "gh", T: s("--body=\"$(cat <<'EOF'\nK\nEOF\n)\"")}}, ""},
		{"gh issue view 5", nil, ""},
		{"gh pr checkout 5", nil, ""},
		{"gh pr list", nil, ""},
		{"gh repo create --push --source .", []pubXStep{{K: "gh"}, {K: "git-push", D: s("."), RU: true}}, ""},
		{"gh repo create r --private --push", []pubXStep{{K: "gh"}, {K: "git-push", RU: true}}, ""},
		{"gh repo create r --source=$S --push", []pubXStep{{K: "gh"}, {K: "git-push", DU: true, RU: true}}, ""},
		{"gh $X gist create a", nil, ""},
		{"gh", nil, ""},
		{"GH_TOKEN=x gh release upload v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		// A GIT_ assignment does not concern gh.
		{"GIT_DIR=x gh release upload v1 a.bin", []pubXStep{{K: "gh", F: s("a.bin")}}, ""},
		{"gh pr list && gh gist create a", []pubXStep{{K: "gh", F: s("a")}}, ""},
	})
}

func TestPubXShellStructure(t *testing.T) {
	add := func(p ...string) pubXStep { return pubXStep{K: "git-add", P: pubXNorm(p)} }
	pubXRun(t, []pubXCase{
		{"git add a; git add b", []pubXStep{add("a"), add("b")}, ""},
		{"git add a && git add b", []pubXStep{add("a"), add("b")}, ""},
		{"git add a || git add b", []pubXStep{add("a"), add("b")}, ""},
		{"git add a | git add b", []pubXStep{add("a"), add("b")}, ""},
		{"git add a & git add b", []pubXStep{add("a"), add("b")}, ""},
		{"git add a\ngit add b", []pubXStep{add("a"), add("b")}, ""},
		{"git add a |& tee log", []pubXStep{add("a")}, ""},
		{"git add a;; git add b", []pubXStep{add("a"), add("b")}, ""},
		{"(git add a)", []pubXStep{add("a")}, ""},
		{"((((git add a))))", []pubXStep{add("a")}, ""},
		{")))) git add a", []pubXStep{add("a")}, ""},
		{"git add a 2>/dev/null", []pubXStep{add("a")}, ""},
		{"git add a >log 2>&1", []pubXStep{add("a")}, ""},
		{"git add -A && git commit -m x && git push", []pubXStep{{K: "git-add", All: true}, {K: "git-commit"}, {K: "git-push"}}, ""},
		{"# git add -A", nil, ""},
		{"echo hi # git add -A", nil, ""},
		{"git add a.txt # trailing comment", []pubXStep{add("a.txt")}, ""},
		{"echo git add -A", nil, ""},
		{"", nil, ""},
		{"   \t  \n ", nil, ""},
		{"X=1", nil, ""},
		{"git add 'unterminated", []pubXStep{add("unterminated")}, ""},
		{`git add "unterminated`, []pubXStep{add("unterminated")}, ""},
		// Reserved words and brace groups: the reader takes the first word as
		// the program, so a git command after {, !, then, do, else is lost.
		{"{ git add a; }", []pubXStep{add("a")}, ""},
		{"! git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"if true; then git push; else git push -f; fi", []pubXStep{{K: "git-push"}, {K: "git-push"}}, ""},
		{`for f in a b; do git add "$f"; done`, []pubXStep{{K: "git-add", P: s("a")}, {K: "git-add", P: s("b")}}, ""},
		{`while read f; do git add "$f"; done < list`, []pubXStep{{K: "git-add", PU: true}}, ""},
		{"coproc git push", []pubXStep{{K: "git-push"}}, ""},
		// Command substitution: read as a nested command.
		{"echo $(git add -A)", []pubXStep{{K: "git-add", All: true}}, ""},
		{"x=$(git push)", []pubXStep{{K: "git-push"}}, ""},
		// sh -c, bash -c and eval: the text is read as a command.
		{"sh -c 'git add -A'", []pubXStep{{K: "git-add", All: true}}, ""},
		{`bash -c "git push"`, []pubXStep{{K: "git-push"}}, ""},
		{"eval git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"eval 'git push'", []pubXStep{{K: "git-push"}}, ""},
	})
}

func TestPubXDirectories(t *testing.T) {
	pubXRun(t, []pubXCase{
		{"cd /abs && git add .", []pubXStep{{K: "git-add", D: s("/abs"), P: s(".")}}, ""},
		{"cd repo && git add .", []pubXStep{{K: "git-add", D: s("repo"), P: s(".")}}, ""},
		{"cd a && cd b && git add .", []pubXStep{{K: "git-add", D: s("a", "b"), P: s(".")}}, ""},
		{"cd a && cd .. && git add .", []pubXStep{{K: "git-add", D: s("a", ".."), P: s(".")}}, ""},
		{"cd ~ && git add .", []pubXStep{{K: "git-add", D: s("~"), P: s(".")}}, ""},
		{"cd ~/repo && git push", []pubXStep{{K: "git-push", D: s("~/repo")}}, ""},
		{`cd "a b" && git add .`, []pubXStep{{K: "git-add", D: s("a b"), P: s(".")}}, ""},
		{"cd -P x && git add .", []pubXStep{{K: "git-add", D: s("x"), P: s(".")}}, ""},
		{"cd -L -- x && git add .", []pubXStep{{K: "git-add", D: s("x"), P: s(".")}}, ""},
		{"cd repo && git -C sub add .", []pubXStep{{K: "git-add", D: s("repo", "sub"), P: s(".")}}, ""},
		{"cd repo && git -C ../other add .", []pubXStep{{K: "git-add", D: s("repo", "../other"), P: s(".")}}, ""},
		{"cd ~/x && git -C ~/y add .", []pubXStep{{K: "git-add", D: s("~/x", "~/y"), P: s(".")}}, ""},
		{"cd a && git add . ; git push", []pubXStep{{K: "git-add", D: s("a"), P: s(".")}, {K: "git-push", D: s("a")}}, ""},
		{"cd a && git add . &", []pubXStep{{K: "git-add", D: s("a"), P: s(".")}}, ""},
		{"cd a && git add -A && git commit -m x && git push origin main", []pubXStep{
			{K: "git-add", D: s("a"), All: true}, {K: "git-commit", D: s("a")}, {K: "git-push", D: s("a"), R: s("main")}}, ""},
		{"cd repo && (git add -A)", []pubXStep{{K: "git-add", D: s("repo"), All: true}}, ""},
		{"cd x && gh release upload v1 a.bin", []pubXStep{{K: "gh", D: s("x"), F: s("a.bin")}}, ""},
		{"git add . && cd elsewhere", []pubXStep{{K: "git-add", P: s(".")}}, ""},
		// Unknown directory.
		{"cd - && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"cd && git add .", []pubXStep{{K: "git-add", D: s("~"), P: s(".")}}, ""},
		{"cd -- && git add .", []pubXStep{{K: "git-add", D: s("~"), P: s(".")}}, ""},
		{"cd a b && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"cd ~bob && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"cd $X && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{`cd "$HOME/x" && git add .`, []pubXStep{{K: "git-add", D: s("~/x"), P: s(".")}}, ""},
		{"cd ${HOME}/x && git add .", []pubXStep{{K: "git-add", D: s("~/x"), P: s(".")}}, ""},
		{"cd $HOME && git add .", []pubXStep{{K: "git-add", D: s("~"), P: s(".")}}, ""},
		{"cd $HOMEX && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{`cd "$HOME/$X" && git add .`, []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"cd $(git rev-parse --show-toplevel) && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"cd $DIR && git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
		{"cd $X && gh api x --input b.json", []pubXStep{{K: "gh", DU: true, F: s("b.json")}}, ""},
		// A cd whose failure does not stop the step: the step may run in
		// the new directory or in the old one, and both are scanned.
		{"cd repo; git add -A", []pubXStep{{K: "git-add", D: s("repo"), Alt: [][]string{nil}, All: true}}, ""},
		{"cd a\ngit add .", []pubXStep{{K: "git-add", D: s("a"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"cd a; cd b; git add .", []pubXStep{{K: "git-add", D: s("a", "b"), Alt: [][]string{s("b"), s("a"), nil}, P: s(".")}}, ""},
		{"cd a && cd b; git add .", []pubXStep{{K: "git-add", D: s("a", "b"), Alt: [][]string{s("a"), nil}, P: s(".")}}, ""},
		{"cd a && git add . ; git push", []pubXStep{{K: "git-add", D: s("a"), P: s(".")}, {K: "git-push", D: s("a"), Alt: [][]string{nil}}}, ""},
		{"cd a || exit && git add .", []pubXStep{{K: "git-add", D: s("a"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"cd x |& git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"true | cd x && git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"! cd x && git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		// A subshell keeps its cd to itself.
		{"(cd repo && git add -A)", []pubXStep{{K: "git-add", D: s("repo"), All: true}}, ""},
		{"(cd repo) && git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"(cd sub && git add .) && git add top", []pubXStep{{K: "git-add", D: s("sub"), P: s(".")}, {K: "git-add", P: s("top")}}, ""},
		{"(cd sub; git add .); git add top", []pubXStep{{K: "git-add", D: s("sub"), Alt: [][]string{nil}, P: s(".")}, {K: "git-add", P: s("top")}}, ""},
		{"(((cd a && git add b", []pubXStep{{K: "git-add", D: s("a"), P: s("b")}}, ""},
		{"pushd repo && git commit -m x", []pubXStep{{K: "git-commit", D: s("repo")}}, ""},
		{"pushd x; git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"pushd x && popd && git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"pushd && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"popd && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"builtin cd x && git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"command cd x && git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		{"time cd x && git add .", []pubXStep{{K: "git-add", D: s("x"), Alt: [][]string{nil}, P: s(".")}}, ""},
		// A relative cd in a loop moves on each turn.
		{"for d in a b; do cd x; git add .; done", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"for d in a b; do cd /abs && git add .; done", []pubXStep{{K: "git-add", D: s("/abs"), P: s(".")}}, ""},
		// Environment.
		{"FOO=1 git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"GIT_DIR=x git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
		{"GIT_WORK_TREE=/w git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
		{"cd repo && GIT_DIR=x git add .", []pubXStep{{K: "git-add", D: s("repo"), DU: true, P: s(".")}}, ""},
		{"env GIT_DIR=x git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
		{"env GIT_WORK_TREE=x git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		// export changes the git directory of later commands; limit 8 lists
		// "a directory changed through a variable" as not seen.
		{"export GIT_DIR=x && git add -A", []pubXStep{{K: "git-add", All: true}}, ""},
		{"cd '~/x' && git add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"git -C '~/y' add .", []pubXStep{{K: "git-add", DU: true, P: s(".")}}, ""},
		{"{ cd repo && git add -A; }", []pubXStep{{K: "git-add", D: s("repo"), All: true}}, ""},
		{"cd repo && { git add -A; }", []pubXStep{{K: "git-add", D: s("repo"), All: true}}, ""},
		{"env -C sub git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
		{"env --chdir=sub git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
		{"sudo -D sub git add -A", []pubXStep{{K: "git-add", All: true, DU: true}}, ""},
	})
}

func TestPubXWrappers(t *testing.T) {
	push := []pubXStep{{K: "git-push"}}
	pubXRun(t, []pubXCase{
		{"command git push", push, ""},
		{"sudo git push", push, ""},
		{"sudo -u bob git push", push, ""},
		{"env X=1 git push", push, ""},
		{"time git push", push, ""},
		{"time -p git push", push, ""},
		{"exec git push", push, ""},
		{"nohup git push &", push, ""},
		{"nohup git push > /dev/null 2>&1 &", push, ""},
		{"nice -n 5 git push", push, ""},
		{"timeout 30 git push", push, ""},
		{"xargs git add < list", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"find . -name '*.txt' | xargs git add", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"ls | xargs -I{} git add {}", []pubXStep{{K: "git-add", P: s("{}"), PU: true}}, ""},
		{"xargs -0 git add", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"cd repo && xargs git add < l", []pubXStep{{K: "git-add", D: s("repo"), PU: true}}, ""},
		{"xargs -n1 gh gist create", []pubXStep{{K: "gh", Un: s(pubXStdin, pubXXargs)}}, ""},
		{"xargs gh release upload v1", []pubXStep{{K: "gh", Un: s(pubXXargs)}}, ""},
		// flock FILE CMD: the wrapper table reads the lock file operand.
		{"flock /tmp/l git push", push, ""},
		// Gaps: wrappers unwrapShellWrappers does not know. Limit 8 does not
		// list them; reported.
		{"find . -name '*.md' -exec git add {} +", []pubXStep{{K: "git-add", PU: true}}, ""},
		{"command -v git", nil, ""},
		{"sudo", nil, ""},
		{"env", nil, ""},
		{"env GIT_X git add .", nil, ""},
	})
}

func TestPubXLargeInputs(t *testing.T) {
	big := strings.Repeat("git add file_"+strings.Repeat("x", 90)+".txt && ", 1000) + "git push"
	if len(big) < 100*1024 {
		t.Fatalf("command is %d bytes, want over 100 KiB", len(big))
	}
	start := time.Now()
	got := ReadPublishCommand(big)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("100 KiB command took %v", d)
	}
	if len(got.Steps) != 1001 || got.Steps[1000].Kind != "git-push" {
		t.Errorf("got %d steps", len(got.Steps))
	}
	deep := strings.Repeat("(", 20000) + "cd a && git add b" + strings.Repeat(")", 20000)
	start = time.Now()
	steps := pubXSteps(deep)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("nested parentheses took %v", d)
	}
	if want := []pubXStep{{K: "git-add", D: s("a"), P: s("b")}}; !reflect.DeepEqual(steps, want) {
		t.Errorf("nested: got %+v want %+v", steps, want)
	}
	unbalanced := strings.Repeat(")", 5000) + "cd a && )) git add b" + strings.Repeat("(", 5000)
	if steps := pubXSteps(unbalanced); len(steps) != 1 || steps[0].K != "git-add" {
		t.Errorf("unbalanced: %+v", steps)
	}
	quotes := strings.Repeat(`"'`, 20000) + " git add a"
	_ = ReadPublishCommand(quotes)
}

// pubXRand returns n characters of alpha from a fixed xorshift sequence.
func pubXRand(alpha string, n int, seed uint32) string {
	b := make([]byte, n)
	x := seed*2654435761 + 12345
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = alpha[int(x%uint32(len(alpha)))]
	}
	return string(b)
}

const (
	pubXAN  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	pubXLo  = "abcdefghijklmnopqrstuvwxyz0123456789"
	pubXHex = "0123456789abcdef"
)

// pubXProviderKeys returns one synthetic key line per provider rule.
func pubXProviderKeys() map[string]string {
	return map[string]string{
		"github-pat":               secretTestPAT(),
		"github-oauth":             "gho_" + pubXRand(pubXAN, 36, 1),
		"github-app-token":         "ghs_" + pubXRand(pubXAN, 36, 2),
		"github-fine-grained-pat":  "github_pat_" + pubXRand(pubXAN, 82, 3),
		"gitlab-pat":               "glpat-" + pubXRand(pubXAN, 20, 4),
		"slack-bot-token":          "xoxb-" + "1234567890" + "-" + "0987654321" + "-" + pubXRand(pubXAN, 24, 5),
		"stripe-access-token":      "sk_" + "live_" + pubXRand(pubXAN, 24, 6),
		"npm-access-token":         "npm_" + pubXRand(pubXLo, 36, 7),
		"gcp-api-key":              "AIza" + pubXRand(pubXAN, 35, 8),
		"huggingface-access-token": "hf_" + pubXRand("abcdefghijklmnopqrstuvwxyz", 34, 9),
		"digitalocean-pat":         "dop_v1_" + pubXRand(pubXHex, 64, 10),
		"shopify-access-token":     "shpat_" + pubXRand(pubXHex, 32, 11),
		"linear-api-key":           "lin_api_" + pubXRand(pubXLo, 40, 12),
		"age-secret-key":           "AGE-SECRET-KEY-1" + pubXRand("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58, 13),
		"postman-api-token":        "PMAK-" + pubXRand(pubXHex, 24, 14) + "-" + pubXRand(pubXHex, 34, 15),
		"anthropic-api-key":        "sk-ant-" + "api03-" + pubXRand(pubXAN, 93, 16) + "AA",
		"openai-api-key":           "sk-proj-" + pubXRand(pubXAN, 58, 17) + "T3Blbk" + "FJ" + pubXRand(pubXAN, 58, 18),
		"sendgrid-api-token":       "SG." + pubXRand(pubXAN, 22, 19) + "." + pubXRand(pubXAN, 43, 20),
		"pypi-upload-token":        "pypi-" + "AgEIcHlwaS5vcmc" + pubXRand(pubXAN, 60, 21),
		"doppler-api-token":        "dp.pt." + pubXRand(pubXLo, 43, 24),
		"private-key": "-----BEGIN " + "RSA PRIVATE KEY-----\n" + pubXRand(pubXAN, 64, 22) + "\n" +
			pubXRand(pubXAN, 64, 23) + "\n-----END " + "RSA PRIVATE KEY-----",
	}
}

// pubXExcludedKeys returns one fixture per rule in publishExcludedRules.
func pubXExcludedKeys() map[string]string {
	return map[string]string{
		"aws-access-token":         "aws_key = " + publishTestAWSKeyID(),
		"yandex-aws-access-token":  "yandex_key = YC" + pubXRand(pubXAN, 38, 27),
		"jwt":                      "token = eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + pubXRand(pubXAN, 43, 25),
		"jwt-base64":               "blob = ZXlK" + "aGJHY2lPaU" + pubXRand(pubXAN, 60, 28),
		"curl-auth-user":           "curl -u admin:" + pubXRand(pubXAN, 20, 29) + " https://example.com",
		"curl-auth-header":         `curl -H "Authorization: Bearer ` + pubXRand(pubXAN, 32, 30) + `" https://example.com`,
		"sourcegraph-access-token": "token = sgp_" + pubXRand(pubXHex, 40, 26),
	}
}

func TestPubXScanProviderFormats(t *testing.T) {
	keys := pubXProviderKeys()
	if len(keys) < 8 {
		t.Fatal("fewer than 8 formats")
	}
	for rule, key := range keys {
		t.Run(rule, func(t *testing.T) {
			text := "# config\nvalue = " + key + "\n"
			got, skipped := ScanPublishFile("cfg/settings.txt", text)
			if skipped {
				t.Fatal("skipped")
			}
			found := false
			for _, f := range got {
				found = found || f.Rule == rule
				if f.File != "cfg/settings.txt" {
					t.Errorf("finding names %q", f.File)
				}
			}
			if !found {
				t.Fatalf("rule %s not reported: %+v", rule, got)
			}
			b, _ := json.Marshal(got)
			for _, line := range strings.Split(key, "\n") {
				for i := 0; i+12 <= len(line); i += 6 {
					if strings.Contains(string(b), line[i:i+12]) {
						t.Fatalf("a finding holds part of the key")
					}
				}
			}
		})
	}
	// All formats in one file: one finding per format, none excluded.
	var all strings.Builder
	for _, k := range keys {
		all.WriteString("v = " + k + "\n")
	}
	got, _ := ScanPublishFile("all.txt", all.String())
	rules := map[string]bool{}
	for _, f := range got {
		rules[f.Rule] = true
	}
	for r := range keys {
		if !rules[r] {
			t.Errorf("combined file misses %s", r)
		}
	}
}

func TestPubXScanExcludedRules(t *testing.T) {
	ex := pubXExcludedKeys()
	for _, id := range publishExcludedRules {
		text, ok := ex[id]
		if !ok {
			t.Errorf("no fixture for excluded rule %s", id)
			continue
		}
		t.Run(id, func(t *testing.T) {
			if !secretTestHas(classifySecrets(text+"\n", maximumSecretMaxBytes), id) {
				t.Fatalf("fixture does not match %s; the test proves nothing", id)
			}
			got, skipped := ScanPublishFile("deploy.sh", text+"\n")
			if skipped {
				t.Fatal("skipped")
			}
			for _, f := range got {
				if f.Rule == id {
					t.Fatalf("excluded rule %s reported", id)
				}
			}
		})
	}
}

func TestPubXScanEdges(t *testing.T) {
	key := secretTestPAT()
	if got, skipped := ScanPublishFile("a.txt", ""); got != nil || skipped {
		t.Errorf("empty text: %v %v", got, skipped)
	}
	// Over 1 MiB: a key at the start is found, a key past 1 MiB is not
	// (classifySecrets reads 1 MiB; limit 8 lists keys past the caps as not seen).
	pad := strings.Repeat("a b c d e f g h\n", (1<<20)/16+16)
	if got, _ := ScanPublishFile("big.txt", "k = "+key+"\n"+pad); len(got) != 1 {
		t.Errorf("key at start of 1 MiB+ text: %+v", got)
	}
	if got, _ := ScanPublishFile("big.txt", pad+"k = "+key+"\n"); len(got) != 0 {
		t.Errorf("key past 1 MiB: %+v", got)
	}
	// Binary content with a non-binary name is scanned.
	if got, skipped := ScanPublishFile("data/blob.dat", "\x00\x01k = "+key+"\n"); skipped || len(got) != 1 {
		t.Errorf("binary content, text name: %v %v", got, skipped)
	}
	// Invalid UTF-8 must not panic.
	_, _ = ScanPublishFile("x.txt", "\xff\xfe k = "+key)
}

func TestPubXPublishSkipBoundary(t *testing.T) {
	head := func(nulAt, n int) []byte {
		b := []byte(strings.Repeat("x", n))
		if nulAt >= 0 {
			b[nulAt] = 0
		}
		return b
	}
	cases := []struct {
		name string
		head []byte
		want bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"NUL at 0", head(0, 10), true},
		{"NUL at 7999", head(7999, 9000), true},
		{"NUL at 8000", head(8000, 9000), false},
		{"NUL at 7999, head exactly 8000", head(7999, 8000), true},
		{"no NUL, 8000", head(-1, 8000), false},
	}
	for _, tc := range cases {
		if got := PublishSkip("img/logo.png", tc.head); got != tc.want {
			t.Errorf("%s: PublishSkip = %v, want %v", tc.name, got, tc.want)
		}
	}
	key := "k = " + secretTestPAT() + "\n"
	at := func(i int) string {
		b := []byte(strings.Repeat("x", 9000))
		b[i] = 0
		return string(b) + "\n" + key
	}
	if _, skipped := ScanPublishFile("img/logo.png", at(7999)); !skipped {
		t.Error("NUL at 7999: not skipped")
	}
	if got, skipped := ScanPublishFile("img/logo.png", at(8000)); skipped || len(got) != 1 {
		t.Errorf("NUL at 8000: skipped=%v findings=%+v, want scanned with one finding", skipped, got)
	}
}

func TestPubXPublishSkipPaths(t *testing.T) {
	bin := []byte("\x00binary")
	txt := []byte("plain text")
	cases := []struct {
		path      string
		thirdPty  bool // skipped with any content
		binaryExt bool // skipped with binary content only
		note      string
	}{
		// Third-party group, positive.
		{"gitleaks.toml", true, false, ""},
		{"go.mod", true, false, ""},
		{"go.sum", true, false, ""},
		{"sub/go.work", true, false, ""},
		{"go.work.sum", true, false, ""},
		{"vendor/modules.txt", true, false, ""},
		{"vendor/github.com/x/y/z.go", true, false, ""},
		{"vendor/golang.org/x/net/a.go", true, false, ""},
		{"vendor/k8s.io/api/a.go", true, false, ""},
		{"gradlew", true, false, ""},
		{"tools/gradlew.bat", true, false, ""},
		{"gradle.lockfile", true, false, ""},
		{"mvnw", true, false, ""},
		{"mvnw.cmd", true, false, ""},
		{".mvn/wrapper/MavenWrapperDownloader.java", true, false, ""},
		{"node_modules", true, false, ""},
		{"web/node_modules/a/b.js", true, false, ""},
		{"deno.lock", true, false, ""},
		{"npm-shrinkwrap.json", true, false, ""},
		{"package-lock.json", true, false, ""},
		{"pnpm-lock.yaml", true, false, ""},
		{"yarn.lock", true, false, ""},
		{"bower_components/x/y.js", true, false, ""},
		{"static/jquery-3.6.0.min.js", true, false, ""},
		{"js/bootstrap.js.map", true, false, ""},
		{"swagger-ui.js", true, false, ""},
		{"javascript.json", true, false, ""},
		{"Pipfile.lock", true, false, ""},
		{"poetry.lock", true, false, ""},
		{"venv/lib/python3.11/site-packages/x.py", true, false, ""},
		{"VENV/lib64/x", true, false, "(?i)"},
		{"env/lib/x.py", true, false, ""},
		{"lib/python3.11/x.py", true, false, ""},
		{"python/3.11/lib/x", true, false, ""},
		{"requests-2.31.0.dist-info/METADATA", true, false, ""},
		{"vendor/bundle/ruby/x.rb", true, false, ""},
		{"vendor/ruby/x", true, false, ""},
		{"gradle/verification-metadata.xml", true, false, ""},
		{"Database.refactorlog", true, false, ""},
		{"sub/.git", true, false, ""},
		// The global allowlist is not anchored at the start for some
		// patterns: a name the agent chooses can match. Reported as a gap.
		{"notes-gitleaks.toml.md", true, false, "unanchored gitleaks\\.toml"},
		{"lego.sum", true, false, "unanchored go\\.sum$"},
		{"x-verification-metadata.xml.txt", true, false, "unanchored"},
		// Third-party near misses.
		{"go.summary", false, false, ""},
		{"GO.SUM", false, false, "case-sensitive"},
		{"Package-Lock.json", false, false, "case-sensitive"},
		{"src/package-lock.json.go", false, false, ""},
		{"node_modulesx/a.js", false, false, ""},
		{"vendor/example.com/x.go", false, false, ""},
		{"vendor/modules.txt.bak", false, false, ""},
		{"mygradlew", false, false, ""},
		{"yarn.lock.txt", false, false, ""},
		{"jquery.js.txt", false, false, ""},
		{"Pipfile", false, false, ""},
		{"venv/libx", false, false, ""},
		{".gitx", false, false, ""},
		// Binary group, positive (any case).
		{"a.png", false, true, ""},
		{"A.PNG", false, true, ""},
		{"a.jpg", false, true, ""},
		{"a.JPEG", false, true, ""},
		{"a.gif", false, true, ""},
		{"a.bmp", false, true, ""},
		{"a.svg", false, true, ""},
		{"a.tif", false, true, ""},
		{"a.tiff", false, true, ""},
		{"f.eot", false, true, ""},
		{"f.otf", false, true, ""},
		{"f.TTF", false, true, ""},
		{"f.woff", false, true, ""},
		{"f.woff2", false, true, ""},
		{"d.doc", false, true, ""},
		{"d.docx", false, true, ""},
		{"d.xls", false, true, ""},
		{"d.xlsx", false, true, ""},
		{"d.pdf", false, true, ""},
		{"d.bin", false, true, ""},
		{"d.socket", false, true, ""},
		{"d.vsidx", false, true, ""},
		{"d.v2", false, true, ""},
		{"d.suo", false, true, ""},
		{"d.wsuo", false, true, ""},
		{"d.pdb", false, true, ""},
		{"d.exe", false, true, ""},
		{"d.gltf", false, true, ""},
		{"x.gem", false, true, ""},
		// Upstream quirk: the pattern is "|.dll|" (any character, then dll),
		// so a plain .dll name is not on the list and is scanned.
		{"a.dll", false, false, "upstream .dll quirk"},
		{"a..dll", false, true, ""},
		{"x.GEM", false, false, "\\.gem$ is case-sensitive"},
		// Binary near misses.
		{"logo.png.txt", false, false, ""},
		{"a.pngx", false, false, ""},
		{"a.jpegs", false, false, ""},
		{"font.woff3", false, false, ""},
		{"a.exe.bak", false, false, ""},
		{"png", false, false, ""},
	}
	for _, tc := range cases {
		if got := PublishSkip(tc.path, nil); got != tc.thirdPty {
			t.Errorf("%s (%s): PublishSkip(nil) = %v, want %v", tc.path, tc.note, got, tc.thirdPty)
		}
		if got := PublishSkip(tc.path, txt); got != tc.thirdPty {
			t.Errorf("%s: PublishSkip(text) = %v, want %v", tc.path, got, tc.thirdPty)
		}
		if got := PublishSkip(tc.path, bin); got != (tc.thirdPty || tc.binaryExt) {
			t.Errorf("%s (%s): PublishSkip(binary) = %v, want %v", tc.path, tc.note, got, tc.thirdPty || tc.binaryExt)
		}
	}
}

func TestPubXPublishSkipBackslash(t *testing.T) {
	bin := []byte("\x00")
	if runtime.GOOS == "windows" {
		if !PublishSkip(`web\node_modules\a.js`, nil) {
			t.Error("windows: node_modules path with backslashes not skipped")
		}
		return
	}
	// On Unix a backslash is a file name character: filepath.ToSlash keeps
	// it, so a third-party pattern anchored on "/" does not match.
	for _, p := range []string{`web\node_modules\a.js`, `deps\yarn.lock`, `vendor\github.com\x\y.go`} {
		if PublishSkip(p, nil) {
			t.Errorf("%s skipped on unix", p)
		}
	}
	// A pattern without a "/" still matches: an extension, or a name at the
	// start of the string.
	if !PublishSkip(`assets\logo.png`, bin) || !PublishSkip(`ASSETS\LOGO.PNG`, bin) {
		t.Error(`assets\logo.png with binary content not skipped`)
	}
	// "(?:^|/)node_modules(?:/.*)?$" needs "/" or the end after the name.
	if PublishSkip(`node_modules\a.js`, nil) {
		t.Error(`node_modules\a.js skipped on unix`)
	}
}

func TestPubXResolveFlatPrefix(t *testing.T) {
	fields := map[string]interface{}{
		"parameters.publish_scan": map[string]interface{}{
			"status": "found",
			"nested": map[string]interface{}{"deep": 3},
			"nilval": nil,
		},
		"parameters.str": "text",
		"a.b":            "flat-string",
		"a":              map[string]interface{}{"b": map[string]interface{}{"c": "from-root"}},
		"x.y":            map[string]interface{}{"z": "longer"},
		"x":              map[string]interface{}{"y": map[string]interface{}{"z": "shorter"}},
	}
	cases := []struct {
		path string
		want interface{}
		ok   bool
	}{
		{"parameters.publish_scan.status", "found", true},
		{"parameters.publish_scan.nested.deep", 3, true},
		{"parameters.publish_scan.nilval", nil, true},
		{"parameters.publish_scan.missing", nil, false},
		{"parameters.publish_scan.status.more", nil, false}, // walk hits a string
		{"parameters.str.x", nil, false},                    // prefix value not a map
		{"parameters.none.x", nil, false},                   // no prefix key
		{"single", nil, false},                              // one part: no prefix to try
		{"", nil, false},
		{"x.y.z", "longer", true}, // the longest prefix wins
		// The longest prefix decides even when its walk fails: "a.b" is a
		// string, so a.b.c is missing although a -> b -> c exists. Correct
		// for resolveField, which walks from the root map before this runs.
		{"a.b.c", nil, false},
	}
	for _, tc := range cases {
		got, ok := resolveFlatPrefix(tc.path, fields)
		if ok != tc.ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("resolveFlatPrefix(%q) = %v, %v; want %v, %v", tc.path, got, ok, tc.want, tc.ok)
		}
	}
	// Through resolveField: the root walk a -> b -> c runs first.
	if v, ok := resolveField("a.b.c", fields); !ok || v != "from-root" {
		t.Errorf("resolveField(a.b.c) = %v, %v; want from-root", v, ok)
	}
	// resolveField falls back to the flat prefix when the root walk misses.
	if v, ok := resolveField("parameters.publish_scan.nested.deep", fields); !ok || v != 3 {
		t.Errorf("resolveField(parameters.publish_scan.nested.deep) = %v, %v", v, ok)
	}
	if _, ok := resolveFlatPrefix("a.b.c", map[string]interface{}{}); ok {
		t.Error("empty fields resolved")
	}
}

// pubXSeeds are fuzz seeds taken from the tables above.
var pubXSeeds = []string{
	"git add -A", "git add -fA -- -x", "git commit -am m -F f.txt p", "git push origin +a:b :c HEAD",
	"cd a && git -C b add .", "(cd a && git add -A)", "gh gist create a -", "gh release create v1 a#b -F n",
	"gh api x --input b -F k=@c", "xargs git add", "GIT_DIR=x git add .", "git push --recurse-submodules on-demand",
	"{ git add a; }", "cd '~/x' && git add .", "git add $'a'", "gh gist edit 1 -a x", "",
	"cd -- x && git add $F", "git -c core.worktree=x add", "gh release upload v1 '#x'",
	"git send-email --to=a@example.invalid 0001-x.patch", "git merge feat && git push", "git apply p.diff && git commit -am m",
	"git stash pop && git push", "git -c push.default=matching push --follow-tags",
}

func FuzzReadPublishCommand(f *testing.F) {
	for _, s := range pubXSeeds {
		f.Add(s)
	}
	kinds := []string{"git-add", "git-commit", "git-push", "git-tag", "gh", "git-alias", "unread", "git-send-email", "git-revs", "git-patch"}
	f.Fuzz(func(t *testing.T, cmd string) {
		start := time.Now()
		got := ReadPublishCommand(cmd)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("took %v for %d bytes", d, len(cmd))
		}
		for _, st := range got.Steps {
			if !slices.Contains(kinds, st.Kind) {
				t.Fatalf("kind %q", st.Kind)
			}
			for _, list := range append([][]string{st.Paths, st.Files, st.Dirs, st.Revs}, st.AltDirs...) {
				for _, v := range list {
					if v == "" {
						t.Fatalf("empty entry in %+v", st)
					}
				}
			}
		}
	})
}

func FuzzScanPublishFile(f *testing.F) {
	key := secretTestPAT()
	f.Add("a.txt", "k = "+key)
	f.Add("img/a.png", "\x00k = "+key)
	f.Add("yarn.lock", "k = "+key)
	f.Add("", "")
	f.Add("x.gem", "\x00")
	f.Fuzz(func(t *testing.T, path, text string) {
		if !utf8.ValidString(path) {
			path = strings.ToValidUTF8(path, "?")
		}
		got, skipped := ScanPublishFile(path, text)
		if skipped && len(got) != 0 {
			t.Fatalf("skipped with findings: %+v", got)
		}
		for _, fd := range got {
			if fd.File != path {
				t.Fatalf("finding names %q, want %q", fd.File, path)
			}
			if fd.Rule == "" || slices.Contains(publishExcludedRules, fd.Rule) {
				t.Fatalf("rule %q", fd.Rule)
			}
		}
	})
}
