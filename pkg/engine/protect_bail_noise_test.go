package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// TestBailNoiseIsNotDenied pins the shell commands that the protected-path
// check used to refuse because it could not read one word, although the word
// cannot reach a protected path. Each row is a real command shape from agent
// traffic. The refusals it keeps are the ones that must stay: a truncated
// pattern, a home or process directory the check cannot name, and a write
// target that reaches a protected path through a name the command sets.
func TestBailNoiseIsNotDenied(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state", "policy.yaml"), []byte("a: b"), 0o644); err != nil {
		t.Fatal(err)
	}
	prefixes := expandPrefixes([]string{home + "/.claude", home + "/state/policy.yaml"})
	cases := []struct {
		cmd  string
		want bool
	}{
		// A pattern the check cannot read stays refused.
		{"python3 edit.py ~/.claude/settings.jso[n", true},
		{"echo x > ~/.claude/settings.js*", true},
		// A home or a process directory the check cannot name is refused
		// on its own, whatever its last part looks like.
		{"python3 edit.py ~+1/x", true},
		{"python3 edit.py ~root/x", true},
		{"python3 edit.py /proc/self/cwd/f", true},
		{"python3 edit.py /proc/1234/task/5/cwd/f", true},
		// A name the command sets to a literal path is read, so the write
		// target is judged by the path it names.
		{"D=" + "/work-out" + "; echo y > $D/queue.sh", false},
		// A "cd" before the assignment is not read: "cd <dir> && NAME=value;"
		// can leave the assignment unrun when the cd fails, so the check keeps
		// its fail-closed answer for a name it cannot resolve. Recorded here so
		// the noise is measured, not hidden.
		{"cd ./out && D=out && mkdir -p $D && echo y > $D/queue.sh", true},
		{"cd ./sub-dir && D=run-7 && echo y > $D/queue.sh", true},
		{"F=notes.md; printf '\\n- entry\\n' >> $F", false},
		// The same name reaching the protected path is refused.
		{"D=~/.claude; echo y > $D/settings.json", true},
		{"D=" + home + "; echo y > $D/../" + ".claude/settings.json", true},
		// Quoted text a shell never globs is an argument, not a pattern.
		{"git status --short | rg '[a-z-]+:$' x", false},
		{"rg '[a-z-]+:$' x", false},
		{"jq -r '[.number,.updatedAt,.title[:60]] | @tsv' x.json", false},
	}
	for _, c := range cases {
		params, _ := json.Marshal(map[string]string{"command": c.cmd})
		env := &domain.ActionEnvelope{ToolName: "Bash", Parameters: params, Cwd: home}
		if hit, reason := ViolatesProtectedPaths(env, prefixes); hit != c.want {
			t.Errorf("ViolatesProtectedPaths(%q) = %v, want %v (%s)", c.cmd, hit, c.want, reason)
		}
	}
}
