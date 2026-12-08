package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// A review claimed that a dynamic expansion sitting inside a bracket expression is
// dropped, so the write target is never seen: "echo pwn > [$X]". It is true inside
// netCheck, which reads the bracket as one atom and loses the expansion. It is not a
// bypass end to end: the command that assigns X, and the bare redirect, are caught by
// other parts of the floor. Pinned here so the claim stays checked at the level the
// hook actually uses.
func TestDynamicInsideBracketIsDenied(t *testing.T) {
	root := t.TempDir()
	guard := filepath.Join(root, ".claude")
	if err := os.MkdirAll(guard, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	prefixes := expandPrefixes([]string{guard})
	t.Setenv("HOME", root)

	cases := []struct{ name, cmd string }{
		{"dyn-in-bracket", "X='a]/../.claude/pwn'; echo pwn > [$X]"},
		{"dyn-plain", "X='.claude/pwn'; echo pwn > [$X]"},
		{"dyn-in-bracket-absolute", "X='a]/../.claude/pwn'; echo pwn > [$X]"},
		{"bracket-no-dyn", "echo pwn > [a]/../.claude/pwn"},
		{"dyn-unguarded-shape", "X='.claude/pwn'; cp a $X"},
	}
	for _, c := range cases {
		params, _ := json.Marshal(map[string]string{"command": c.cmd, "cwd": root})
		env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
		hit, reason := ViolatesProtectedPaths(env, prefixes)
		if !hit {
			t.Errorf("%s: the floor allowed a write that reaches the protected path\n  cmd: %s", c.name, c.cmd)
			continue
		}
		t.Logf("%-24s denied: %s", c.name, reason)
	}
}
