package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShellHitReasonTextWordBoundary(t *testing.T) {
	prefix := strings.Repeat("p", 128)
	cases := []struct {
		word, want string
	}{
		{strings.Repeat("x", 119), strings.Repeat("x", 119)},
		{strings.Repeat("x", 120), strings.Repeat("x", 120)},
		{strings.Repeat("x", 121), strings.Repeat("x", 120) + "…"},
		{strings.Repeat("x", 119) + "é", strings.Repeat("x", 119) + "\xc3…"},
	}
	for _, c := range cases {
		actual := shellHitReasonText(c.word, c.word, "is inside", prefix, nil)
		want := fmt.Sprintf("word %q is inside protected path %s,", c.want, prefix)
		if !strings.Contains(actual, want) {
			t.Errorf("shellHitReasonText(%q) = %q, want it to contain %q", c.word, actual, want)
		}
	}
}

// The reason of a shell protected-path deny names the protected path that
// was reached and the word of the command that reaches it, never a program
// name, an unrelated word or the whole command.
func TestProtectedPathShellReasonNamesPrefixAndWord(t *testing.T) {
	root := t.TempDir()
	guarded := filepath.Join(root, "policies")
	if err := os.MkdirAll(guarded, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other")
	prefixes := []string{other, guarded}
	// hit is the part of the reason that names the word and the protected
	// path. The reason quotes the word with %q and shortens a word longer
	// than 120 bytes (shortRaw), as the long temporary directory of macOS
	// is. On Windows the word can be shown in "/" or "\" spelling.
	type hit struct{ word, rel, prefix string }
	cases := []struct {
		name, cmd string
		want      []hit
		wantText  []string
		notWant   []string
	}{
		{"protected path after python code",
			`python3 -c "import subprocess; subprocess.run([TG,'version'],capture_output=True,text=True)" && ls ` + guarded,
			[]hit{{guarded, "is", guarded}}, nil, []string{"capture_output", "python3"}},
		{"protected path in a here-document",
			"cd /tmp && python3 - <<'EOF'\nimport subprocess\nr=subprocess.run([TG,\"version\"],capture_output=True,text=True)\nprint(open(\"" + guarded + "/x.yaml\").read())\nEOF",
			[]hit{{guarded + "/x.yaml", "is inside", guarded}}, nil, []string{"targets cd", "too large"}},
		{"protected path after a script",
			"cat > /tmp/a.py <<'EOF'\nprint(1)\nEOF\npython3 /tmp/a.py " + guarded,
			nil, []string{`is protected path ` + guarded}, []string{"targets cat"}},
		// A POSIX shell reads an unquoted backslash as an escape: the
		// pattern is written in "/" spelling, which Git Bash also reads.
		{"pattern in a loop",
			"for f in " + filepath.ToSlash(guarded) + "/*.yaml; do sed -i s/a/b/ $f; done",
			[]hit{{guarded + "/*.yaml", "is a pattern that matches", guarded}}, nil, []string{`"$f"`}},
		{"directory above", "rm -rf " + root,
			[]hit{{root, "is a directory above", ""}}, nil, nil},
		{"write into the protected path", "echo x > " + guarded + "/p.yaml",
			[]hit{{guarded + "/p.yaml", "is inside", guarded}}, nil, nil},
		{"word the check cannot read", `rm -rf "$(pwd)/x"`,
			nil, []string{"cannot rule one out", `cannot read the word "$(pwd)/x"`, "protected paths: " + other + ", " + guarded}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hitDeny, reason := ViolatesProtectedPaths(envCmd("Bash", c.cmd), prefixes)
			if !hitDeny {
				t.Fatalf("%q: not denied", c.cmd)
			}
			if !strings.Contains(reason, "-protect-paths") {
				t.Errorf("reason %q does not name the flag", reason)
			}
			for _, h := range c.want {
				forms := []string{h.word, filepath.ToSlash(h.word), filepath.FromSlash(h.word)}
				found := false
				for _, f := range forms {
					want := fmt.Sprintf("word %q %s protected path %s", shortRaw(f), h.rel, h.prefix)
					if strings.Contains(reason, want) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("reason %q, want it to name word %q %s protected path %s", reason, shortRaw(h.word), h.rel, h.prefix)
				}
			}
			for _, w := range c.wantText {
				if !strings.Contains(reason, w) {
					t.Errorf("reason %q, want it to contain %q", reason, w)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(reason, w) {
					t.Errorf("reason %q names %q", reason, w)
				}
			}
		})
	}
}
