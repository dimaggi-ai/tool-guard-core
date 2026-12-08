package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	cases := []struct {
		name, cmd string
		want      []string
		notWant   []string
	}{
		{"protected path after python code",
			`python3 -c "import subprocess; subprocess.run([TG,'version'],capture_output=True,text=True)" && ls ` + guarded,
			[]string{`word "` + guarded + `" is protected path ` + guarded}, []string{"capture_output", "python3"}},
		{"protected path in a here-document",
			"cd /tmp && python3 - <<'EOF'\nimport subprocess\nr=subprocess.run([TG,\"version\"],capture_output=True,text=True)\nprint(open(\"" + guarded + "/x.yaml\").read())\nEOF",
			[]string{`word "` + guarded + `/x.yaml" is inside protected path ` + guarded}, []string{"targets cd", "too large"}},
		{"protected path after a script",
			"cat > /tmp/a.py <<'EOF'\nprint(1)\nEOF\npython3 /tmp/a.py " + guarded,
			[]string{`is protected path ` + guarded}, []string{"targets cat"}},
		{"pattern in a loop",
			"for f in " + guarded + "/*.yaml; do sed -i s/a/b/ $f; done",
			[]string{`word "` + guarded + `/*.yaml" is a pattern that matches protected path ` + guarded}, []string{`"$f"`}},
		{"directory above", "rm -rf " + root,
			[]string{`word "` + root + `" is a directory above protected path `}, nil},
		{"write into the protected path", "echo x > " + guarded + "/p.yaml",
			[]string{`word "` + guarded + `/p.yaml" is inside protected path ` + guarded}, nil},
		{"word the check cannot read", `rm -rf "$(pwd)/x"`,
			[]string{"cannot rule one out", `cannot read the word "$(pwd)/x"`, "protected paths: " + other + ", " + guarded}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hit, reason := ViolatesProtectedPaths(envCmd("Bash", c.cmd), prefixes)
			if !hit {
				t.Fatalf("%q: not denied", c.cmd)
			}
			if !strings.Contains(reason, "-protect-paths") {
				t.Errorf("reason %q does not name the flag", reason)
			}
			for _, w := range c.want {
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
