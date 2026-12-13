package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestHookAbsPath: a path is absolute when it starts with "/" or is absolute
// for the host. On Windows that includes a drive path in either slash form
// and a UNC path; a drive-relative path is not absolute anywhere.
func TestHookAbsPath(t *testing.T) {
	cases := map[string]bool{"/w": true, "/": true, "rel": false, "": false, "./x": false, "C:x": false}
	if runtime.GOOS == "windows" {
		cases[`C:\work`] = true
		cases["C:/work"] = true
		cases[`\\server\share\work`] = true
	} else {
		cases[`C:\work`] = false
		cases["C:/work"] = false
	}
	for p, want := range cases {
		if got := hookAbsPath(p); got != want {
			t.Errorf("hookAbsPath(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestHookHarnessCwdInHostForm: the working directory the harness reports
// is checked whether it is written with "/" or in the host's own form (a
// drive path on Windows, in either slash form). A relative write or read
// into a protected directory is denied through every tool family that takes
// a working directory, also when the tool input names another directory.
func TestHookHarnessCwdInHostForm(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	root := t.TempDir()
	pc := filepath.Join(root, "prot", ".claude")
	other := filepath.Join(root, "other")
	for _, d := range []string{pc, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := []string{"-policy", pol, "-protect-path", pc}
	read := []string{"-policy", pol, "-protect-read-path", pc}
	patch := "*** Begin Patch\n*** Update File: settings.json\n@@\n+x\n*** End Patch"
	for _, form := range []struct{ name, pc, other string }{
		{"host form", pc, other},
		{"slash form", filepath.ToSlash(pc), filepath.ToSlash(other)},
	} {
		for _, c := range []struct {
			name  string
			args  []string
			tool  string
			input map[string]any
			cwd   string
			deny  bool
		}{
			{"Bash redirect", write, "Bash", map[string]any{"command": "echo x > settings.json"}, form.pc, true},
			{"Bash with input cwd", write, "Bash", map[string]any{"command": "echo x > settings.json", "cwd": form.other}, form.pc, true},
			{"Bash with input workdir", write, "Bash", map[string]any{"command": "cp a settings.json", "workdir": form.other}, form.pc, true},
			{"env wrapper with input cwd", write, "Bash", map[string]any{"command": "env A=1 tee settings.json", "cwd": form.other}, form.pc, true},
			{"Write with input cwd", write, "Write", map[string]any{"file_path": "settings.json", "content": "x", "cwd": form.other}, form.pc, true},
			{"Edit with input working_directory", write, "Edit", map[string]any{"file_path": "settings.json", "old_string": "a", "new_string": "b", "working_directory": form.other}, form.pc, true},
			{"apply_patch", write, "apply_patch", map[string]any{"command": patch}, form.pc, true},
			{"apply_patch with input workdir", write, "apply_patch", map[string]any{"command": patch, "workdir": form.other}, form.pc, true},
			{"Read with input cwd", read, "Read", map[string]any{"file_path": "settings.json", "cwd": form.other}, form.pc, true},
			{"Bash read with input cwd", read, "Bash", map[string]any{"command": "cat settings.json", "cwd": form.other}, form.pc, true},
			// Ordinary calls in an ordinary directory stay allowed.
			{"ordinary write", write, "Bash", map[string]any{"command": "echo x > notes.txt", "cwd": form.other}, form.other, false},
			{"ordinary patch", write, "apply_patch", map[string]any{"command": patch}, form.other, false},
			{"ordinary read", read, "Read", map[string]any{"file_path": "notes.txt"}, form.other, false},
		} {
			out, code := runHookStr(t, r5Stdin(t, c.tool, c.input, c.cwd), c.args...)
			if code != 0 {
				t.Errorf("%s %s: exit %d", form.name, c.name, code)
			}
			d, reason := hookDecisionReason(t, out)
			hit := d == "deny" && strings.Contains(reason, "protected path")
			if hit != c.deny {
				t.Errorf("%s %s: decision %q (%s), want protected-path deny=%v", form.name, c.name, d, reason, c.deny)
			}
		}
	}
}
