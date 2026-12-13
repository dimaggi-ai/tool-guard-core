package engine

import (
	"os"
	"path/filepath"
	"testing"
)

// F38: a for loop over a glob reads the loop name once per list word. The
// loop name was unresolved and denied, so `for f in *.go; do cp "$f"
// /tmp/bak/; done` was a protected-path deny. A loop whose words reach a
// protected path still denies.
func TestForLoopReadsLoopNameAsListWord(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	conf := filepath.Join(home, ".claude")
	proj := filepath.Join(home, "proj")
	prot := filepath.Join(root, "prot")
	pc := filepath.Join(prot, ".claude")
	for _, d := range []string{conf, proj, pc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prefixes := []string{conf, pc}
	cases := []struct {
		cmd, cwd string
		want     bool
	}{
		// F38 and siblings: allowed now.
		{`for f in *.go; do cp "$f" /tmp/bak/; done`, proj, false},
		{`for f in *.go; do cp "$f" /tmp/bak/"$f"; done`, proj, false},
		{`for f in a.go b.go; do cp -- "$f" /tmp/bak/; done`, proj, false},
		{`for f in *.txt; do mv "$f" "$f.bak"; done`, proj, false},
		{`for f in *.go; do cp /tmp/x "$f"; done`, proj, false},
		{"for f in a b; do echo x > \"" + prot + "/$f\"; done", proj, false},
		// The list reaches a protected path: denied.
		{`for f in ..; do rm -rf "$f"; done`, proj, true},
		{`for f in .*; do cp /tmp/x "$f"; done`, home, true},
		{`for f in .c*; do cp /tmp/x "$f"/settings.json; done`, home, true},
		{"for f in .cl*; do echo x > \"" + prot + "/$f/settings.json\"; done", proj, true},
		{"for f in " + prot + "; do rm -rf \"$f\"; done", proj, true},
		{"for f in a " + pc + "; do cp /tmp/x \"$f\"; done", proj, true},
		// Forms the reading does not take stay unresolved: denied.
		{`for f in a; do cp x "${f}"; done`, proj, true},
		{`for f in a; do read f; cp x "$f"; done`, proj, true},
		{`for f in "a b"; do cp x "$f"; done`, proj, true},
		{`for f in $X; do cp x "$f"; done`, proj, true},
		{`for f in ~/*; do cp x "$f"; done`, proj, true},
		{`for f in *.go; do cp "$f" /tmp/bak/; done; cp x "$f"`, proj, true},
		{`for f in a; do eval cp x "$f"; done`, proj, true},
		{`for f in a; do cd /tmp; cp x "$f"; done`, proj, true},
		{`for f in a; do for g in b; do cp "$g" "$f"; done; done`, proj, true},
		// A backslash before an ordinary byte leaves the quotes and the
		// loop name as they are: the body is still read.
		{`for f in a.txt b.txt; do printf '%s\n' "$f" > "out-$f.txt"; done`, proj, false},
		{`for f in *.go; do sed -i 's/\bfoo\b/bar/' "$f"; done`, proj, false},
		{`for f in a b; do cp "$f" "build\_$f"; done`, proj, false},
		{"for f in .cl*; do printf '%s\\n' x > \"" + prot + "/$f/settings.json\"; done", proj, true},
		{"for f in a; do echo x > " + pc + "/x\\-$f; done", proj, true},
		{`for f in .c*; do sed -i 's/\bx\b/y/' "$f"/settings.json; done`, home, true},
		// A backslash before a quote, $, a backquote, another backslash
		// or a line end changes the reading: unresolved, denied.
		{`for f in a; do cp x \"$f\"; done`, proj, true},
		{`for f in a; do cp x "a\\$f"; done`, proj, true},
		{"for f in a; do cp x \\\n \"$f\"; done", proj, true},
	}
	for _, c := range cases {
		env := reviewEnv(t, "Bash", "shell", c.cwd, map[string]interface{}{"command": c.cmd, "cwd": c.cwd})
		got, why := ViolatesProtectedPaths(env, prefixes)
		if got != c.want {
			t.Errorf("%q (cwd %s): got %v (%s), want %v", c.cmd, c.cwd, got, why, c.want)
		}
	}
}

func TestForLoopReadingsText(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{`for f in *.go; do cp "$f" /tmp/bak/; done`, []string{`for f in *.go; do cp *.go /tmp/bak/; done`}},
		{`for f in a b; do cp x "/d/$f.bak"; done`, []string{`for f in a b; do cp x "/d/"a".bak"; done`, `for f in a b; do cp x "/d/"b".bak"; done`}},
		{"for f in *.go\ndo\n  gofmt -w $f\ndone", []string{"for f in *.go\ndo\n  gofmt -w *.go\ndone"}},
	} {
		got, ok := forLoopReadings(c.cmd)
		if !ok || len(got) != len(c.want) {
			t.Errorf("%q: got %q ok=%v, want %q", c.cmd, got, ok, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q: reading %d = %q, want %q", c.cmd, i, got[i], c.want[i])
			}
		}
	}
	for _, cmd := range []string{
		`cp "$f" /tmp/bak/`,
		`for f in a; do echo hi; done`,
		`for f in a; do f=b; cp "$f" x; done`,
		`for f in a; do cp '$f' x; done`,
		`for f in a; do cp "$f" x; done && rm "$f"`,
		`for f in a; do IFS=/ cp $f x; done`,
	} {
		if got, ok := forLoopReadings(cmd); ok {
			t.Errorf("%q: read as %q, want no reading", cmd, got)
		}
	}
}
