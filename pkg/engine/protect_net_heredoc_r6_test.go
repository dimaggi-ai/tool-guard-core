package engine

import "testing"

// TestNetZshGlobSkipsHereDocs: zsh does not glob a here-document body or
// the text of arithmetic, so the glob-group rewrite leaves them as they are
// (recorded agent commands with Python in a body were denied as unreadable
// words or as too large). A glob group outside the body is still read.
func TestNetZshGlobSkipsHereDocs(t *testing.T) {
	root := netZshTree(t)
	runNetRows(t, root, []netRow{
		{".", "cat <<'EOF' > out.txt\nopen(path)\nt.count(x)==1\nEOF", false},
		{".", "cat > free/a.py <<'EOF'\ndef gh(path):\n    return open(path).read()\nEOF", false},
		{".", "cat <<-EOF > out.txt\n\tgh(path)\n\tEOF", false},
		{".", "cat <<\\EOF > out.txt\nf(x)\nEOF", false},
		{".", "cat <<E > out.txt\nf(x)", false},
		{".", "cat <<'E' > out.txt\nx(y)\nE\necho x > pr(o|x)t/settings.json", true},
		{".", "cat <<A <<B > out.txt\na(b)\nA\nc(d)\nB\necho x > pr(o|x)t/settings.json", true},
		{".", "cat <<<x(y); echo x > pr(o|x)t/settings.json", true},
		{".", "(( a << 2 ))\necho x > pr(o|x)t/settings.json", true},
		{".", "cat <<E && echo x > pr(o|x)t/settings.json\nbody\nE", true},
	})
}

// TestNetZshGlobOnlyInGlobShells: the rewrite reads zsh and ksh glob
// groups. It applies to text the current shell runs (eval, a substitution)
// and to text a zsh or ksh runs, not to text sh or bash runs or to the
// operands of a script.
func TestNetZshGlobOnlyInGlobShells(t *testing.T) {
	root := netZshTree(t)
	runNetRows(t, root, []netRow{
		{".", "zsh -c 'echo x > pr(o|x)t/settings.json'", true},
		{".", "ksh -c 'echo x > pr@(o)t/settings.json'", true},
		{".", "eval 'echo x > pr(o|x)t/settings.json'", true},
		{".", "echo 'echo x > pr(o|x)t/settings.json' | zsh", true},
		{".", `gh api repos/x/y --jq '"a="+(.b|tostring)+" c="+(.d|join(","))' > out.txt`, false},
	})
}
