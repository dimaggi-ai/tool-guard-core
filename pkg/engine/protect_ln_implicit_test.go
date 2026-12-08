package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Fable, 2026-12-07: `ln -s TARGET` with one operand makes the link in the
// working directory under the base name of TARGET. Run in the directory of a
// protected file, it replaces that file, and 0.9.0 before this fix allowed it.
func TestProtect_LnImplicitDestination(t *testing.T) {
	home := t.TempDir()
	cdir := filepath.Join(home, ".claude")
	work := filepath.Join(home, "work")
	for _, d := range []string{cdir, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(cdir, "settings.json")
	if err := os.WriteFile(file, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	prefixes := expandPrefixes([]string{file})
	cases := []struct {
		cwd, cmd string
		want     bool
	}{
		{cdir, "ln -sf /tmp/settings.json", true},
		{cdir, "ln -f /tmp/settings.json", true},
		{cdir, "ln -s -- /tmp/settings.json", true},
		{work, "cd " + cdir + " && ln -sf /tmp/settings.json", true},
		{work, "ln -sf /tmp/settings.json", false},
		{work, "ln -s /usr/bin/python3", false},
		{work, "ln -s -t " + work + " /tmp/settings.json", false},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			// tg hook passes the harness cwd as a cwd parameter.
			params, err := json.Marshal(map[string]string{"command": tc.cmd, "cwd": tc.cwd})
			if err != nil {
				t.Fatal(err)
			}
			env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params, Cwd: tc.cwd}
			if hit, reason := ViolatesProtectedPaths(env, prefixes); hit != tc.want {
				t.Fatalf("cwd %s: hit=%v want=%v reason=%q", tc.cwd, hit, tc.want, reason)
			}
		})
	}
}
