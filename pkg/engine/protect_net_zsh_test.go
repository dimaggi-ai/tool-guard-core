package engine

import (
	"os"
	"path/filepath"
	"testing"
)

type netRow struct {
	cwd  string // under the tree root
	cmd  string
	want bool
}

func runNetRows(t *testing.T, root string, rows []netRow) {
	t.Helper()
	prefixes := []string{root + "/prot"}
	for _, c := range rows {
		p := map[string]interface{}{"command": c.cmd, "cwd": root + "/" + c.cwd}
		if got := protectHit(t, "Bash", "", p, prefixes); got != c.want {
			t.Errorf("cwd %s: %q: hit = %v, want %v", c.cwd, c.cmd, got, c.want)
		}
	}
}

// netZshTree is workdirTree with prot/settings.json and prot/.git/config.
func netZshTree(t *testing.T) string {
	t.Helper()
	root := workdirTree(t)
	for _, f := range []string{"prot/settings.json", "prot/.git/config"} {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestNetZshCdWithTwoOperands: zsh `cd OLD NEW` (and pushd, chdir) goes to
// the current directory with OLD replaced by NEW. No word names the new
// directory, so a relative write after it is not known to be safe.
func TestNetZshCdWithTwoOperands(t *testing.T) {
	root := netZshTree(t)
	runNetRows(t, root, []netRow{
		{"proj", "cd oj ot && touch settings.json", true},
		{".", "cd proj prot && echo x > settings.json", true},
		{"proj", "cd oj ot; touch settings.json", true},
		{"proj", "pushd oj ot && cp a settings.json", true},
		{"proj", "cd -q oj ot && python3 w.py settings.json", true},
		{"proj", "builtin cd -- oj ot; echo x > settings.json", true},
		{"proj", "cd sub && echo x > settings.json", false},
		{"proj", "cd sub; touch settings.json", false},
		{"proj", "cd .. && echo x > free/settings.json", false},
		{"proj", "cd sub 2>/dev/null && echo x > settings.json", false},
		{"proj", "cd -- sub && touch settings.json", false},
		{"proj", "cd oj ot && cat settings.json", false},
	})
}

// TestNetZshGlobGroups: zsh reads a group glued to a word as alternation
// (.gi(t|x)/config is .git/config), and with extendedglob x#, ^x, x~y and
// (#i) are patterns too. The tokens cut the word at the parenthesis.
func TestNetZshGlobGroups(t *testing.T) {
	root := netZshTree(t)
	runNetRows(t, root, []netRow{
		{".", "echo x > p(r|x)ot/.git/config", true},
		{".", "touch p(r)ot/.git/config", true},
		{".", "cp a pr@(o)t/settings.json", true},
		{".", "echo x > pr(o|x)t/settings.json", true},
		{".", "echo x > pro(t)/settings.json", true},
		{".", "touch (pro|x)t/settings.json", true},
		{".", "echo x > ((prot/)#)settings.json", true},
		{".", "print -r -- free/*(e:'rm -f prot/settings.json':)", true},
		{".", "setopt extendedglob; echo x > pro^x/settings.json", true},
		{".", "setopt extendedglob; echo x > (#i)PROT/settings.json", true},
		{".", "setopt extended_glob; echo x > pro#t/settings.json", true},
		{".", "setopt extendedglob; echo x > pro(t~x)/settings.json", true},
		{".", "setopt $o; echo x > pro^x/settings.json", true},
		{".", "ls free/*(.) > out.txt", false},
		{".", "print -l free/*(om[1,3]) > out.txt", false},
		{".", "(cd free && make) > build.log", false},
		{".", "a=(x y); echo ${a[1]} > out.txt", false},
		{".", "f() { echo hi; }; f > out.txt", false},
		{".", "echo $((1+(2)*3)) > out.txt", false},
		{".", "diff <(ls free) <(ls proj) > out.txt", false},
		{".", `echo "(a)b" 'x(y)z' > out.txt`, false},
		{".", "echo x > free/file(1).txt", false},
		{".", "git log HEAD~1 > out.txt", false},
		{".", "git diff HEAD^ > out.txt", false},
		{".", "grep ^foo free/a > out.txt", false},
		{".", "setopt extendedglob; ls free/^*.o > out.txt", false},
		{".", "setopt extendedglob; rm free/*~free/keep", false},
		{".", "setopt extendedglob; git diff HEAD^ > out.txt", false},
		{".", "setopt extendedglob; echo x# > free/out.txt", false},
		{".", "curl -o page.html 'http://x/a#b'", false},
		{".", "echo x > pr(o)#t/settings.json", true},
		{".", "echo x > pr(o)##t/settings.json", true},
		{".", `echo x > free/a(:h)'q'"r"`, false}, // a group, not a qualifier
		{".", `echo x > free/(x/)#'q'"r"$(echo s)`, true},
		{".", `echo x > free/a\(b\)c(d)`, false},
		{".", `echo x > free/a(b) "unterminated (c)d`, false},
		{".", `echo x > free/a(b) 'unterminated (c)d`, false},
		{".", "echo x > free/a(b'c)d", false},
		// A modifier (:t, :r, :l, :s/../../) can turn a matched name into
		// a protected one: the word is read as an expansion, as free/$(:)
		// is, and a command that also writes is denied.
		{".", "print -l free/*(:t) > out.txt", true},
		{".", "echo x > free/a(:h)", true},
		{".", "touch free/(x/)#y", true},
		{".", "ls -d free/*(:h)", false},
		{".", "echo free/*(:t)", false},
		{".", "print -l free/$(:)", false},
		{".", "print -l free/*", false},
	})
}

// TestNetCaseGlobOptionSpellings: zsh reads option names with the case and
// the underscores ignored, and an option name can come from a quote, an
// escape or an expansion. Each spelling makes PRO[T] match prot.
func TestNetCaseGlobOptionSpellings(t *testing.T) {
	root := netZshTree(t)
	runNetRows(t, root, []netRow{
		{".", "unsetopt caseglob; echo x > PRO[T]/settings.json", true},
		{".", "unsetopt case_glob; touch PRO[T]/settings.json", true},
		{".", "setopt NO_CASE_GLOB; cp a PRO*/settings.json", true},
		{".", "set +o caseglob; echo x > PRO[T]/settings.json", true},
		{".", "shopt -s $'\\x6eocaseglob'; echo x > PRO[T]/settings.json", true},
		{".", `shopt -s noca"se"glob; echo x > PRO[T]/settings.json`, true},
		{".", "o=nocase; shopt -s ${o}glob; echo x > PRO[T]/settings.json", true},
		{".", "shopt -s $(echo nocase)glob; echo x > PRO[T]/settings.json", true},
		{".", "setopt $o; touch PRO[T]/settings.json", true},
		{".", "set -o $o; echo x > PRO[T]/settings.json", true},
		{".", "shopt -s globstar; echo x > out.txt", false},
		{".", "set -o pipefail; echo x > free/out.txt", false},
		{".", "shopt -s nullglob extglob; cp a free/b", false},
		{".", "setopt extendedglob; touch free/f", false},
		{".", "set -- $x; echo x > out.txt", false},
		{".", "set -e -o pipefail; touch free/f", false},
		{".", "shopt -s $o; cat free/f", false},
		{".", "echo $o > out.txt", false},
	})
}
