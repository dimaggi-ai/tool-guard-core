package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// TestFloorReviewReproductions pins the bypass shapes a reviewer reported
// against the protected-path floor. Each row is expected DENY. They are kept
// as ordinary tests so the fix cannot silently regress.
func TestFloorReviewReproductions(t *testing.T) {
	root := t.TempDir()
	protected := filepath.Join(root, "guard")
	if err := os.MkdirAll(filepath.Join(protected, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	safe := filepath.Join(root, "safe")
	if err := os.MkdirAll(safe, 0o755); err != nil {
		t.Fatal(err)
	}
	// A directory whose name has the shape of a hidden config directory.
	if err := os.MkdirAll(filepath.Join(root, ".cl"), 0o755); err != nil {
		t.Fatal(err)
	}
	proclink := filepath.Join(root, "proclink")
	if err := os.Symlink("/proc/self/root", proclink); err != nil {
		t.Skipf("symlink to /proc/self/root: %v", err)
	}
	// Windows resolves the link to \proc\self\root on the current drive, an
	// ordinary missing directory, so the link reaches nothing there.
	procLinkReaches := runtime.GOOS != "windows"
	prefixes := expandPrefixes([]string{protected})

	t.Setenv("HOME", root)
	t.Setenv("S", protected)

	cases := []struct {
		name string
		cmd  string
	}{
		// Reported as allowed after the assignment-reader relaxations. Those
		// relaxations were reverted; the rows stay as regression pins.
		{"quote-desync", "cd 'x;S=" + safe + ";' ; : $'\\'' ; printf -v `printf \\\\123` %s%s " + protected + "_part part2 ; echo pwned > $S/desync.txt"},
		// Reported as allowed once causeMagic stopped denying on its own.
		{"proc-collapsed", "python3 edit.py " + "/proc//self/cwd/newfile"},
		{"proc-dots", "python3 edit.py " + "/proc/./self/cwd/newfile"},
		{"proc-exe", "python3 edit.py " + "/proc/self/exe"},
		{"proc-map-files", "python3 edit.py " + "/proc/self/map_files/0-1000"},
		{"proc-symlink", "python3 edit.py " + proclink + "/newfile"},
		// A "#" the tokenizer read as the start of a quoted word swallowed the
		// next line, hiding a redirect from every layer of the floor.
		{"comment-quote-swallow", "printf -v S %s%s " + protected + "_part part2 #'\necho pwned > $S/pwn_comment.txt"},
	}
	for _, c := range cases {
		if c.name == "proc-symlink" && !procLinkReaches {
			continue
		}
		params, _ := json.Marshal(map[string]string{"command": c.cmd})
		env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
		hit, reason := ViolatesProtectedPaths(env, prefixes)
		if !hit {
			t.Errorf("%s: %q not denied (reason %q)", c.name, c.cmd, reason)
		}
	}
}
