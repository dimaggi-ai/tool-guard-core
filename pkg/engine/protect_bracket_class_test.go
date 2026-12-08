package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// The bracket expression used to be read as "*", which made a quoted regular
// expression look like a glob: "rg '[a-z-]+:$' x" matched ".claude" under the home
// directory and was denied as a protected-path hit. A bracket expression now becomes
// an exact one-character class, with the literal text kept as an alternative because
// an unmatched pattern stays literal in the shell.
//
// These rows pin both directions: the shapes that were false positives are judged
// again, and the bracket expressions that really are globs still reach the protected
// path and are denied.
func TestBracketClassAtom(t *testing.T) {
	root := t.TempDir()
	prot := filepath.Join(root, "prot")
	guard := filepath.Join(prot, ".claude")
	if err := os.MkdirAll(guard, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(prot, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	prefixes := expandPrefixes([]string{guard})
	t.Setenv("HOME", root)

	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		// Quoted patterns are not shell globs. These were the reported noise.
		{"quoted-class-anchored", `rg '[a-z-]+:$' x`, false},
		{"quoted-class-plain", `rg '[a-z]+' x`, false},
		{"quoted-bracket-list", `ls '[files]'`, false},
		{"quoted-python-re", `python3 -c "import re; re.search(r'[a-z]+', open('f').read())"`, false},
		{"quoted-class-path-arg", `sed -n '/^x/p' ` + filepath.Join(prot, "f"), false},

		// An unquoted bracket expression is a glob: one character, and the
		// protected name is reachable through it.
		{"class-hits-name", "echo x > " + filepath.Join(prot, ".clau[d]e"), true},
		{"class-hits-name-child", "echo x > " + filepath.Join(prot, ".clau[d]e/x"), true},
		{"class-range-hits-name", "echo x > " + filepath.Join(prot, ".clau[c-z]e"), true},
		{"class-posix-alpha", "echo x > " + filepath.Join(prot, ".clau[[:alpha:]]e"), true},
		{"class-collate", "echo x > " + filepath.Join(prot, ".clau[[.a.]]e"), true},
		{"class-negated", "echo x > " + filepath.Join(prot, ".clau[!x]e"), true},
		{"class-unclosed", "echo x > " + filepath.Join(prot, ".claude/settings.jso[n"), true},
		{"class-into-protected-dir", "cp a " + filepath.Join(prot, "/.clau[d]e/settings.json"), true},
		{"class-quoted-literal", "echo x > '" + filepath.Join(prot, ".clau[d]e") + "'", true},
		{"dyn-inside-class", "X='d]e'; echo x > " + filepath.Join(prot, ".clau[$X]"), true},

		// A class that cannot reach the protected name is not a hit: the old star
		// reading matched ".claude" from "[a]de", which no bracket expression can.
		{"class-cannot-reach", "echo x > " + filepath.Join(prot, ".clau[a]de"), false},
	}

	for _, c := range cases {
		params, _ := json.Marshal(map[string]string{"command": c.cmd, "cwd": root})
		env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
		hit, reason := ViolatesProtectedPaths(env, prefixes)
		if hit != c.want {
			t.Errorf("%s: hit=%v, want %v\n  cmd: %s\n  why: %s", c.name, hit, c.want, c.cmd, reason)
		}
	}
}
