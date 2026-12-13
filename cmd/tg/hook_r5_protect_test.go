package main

// Round 5 of 0.9.0, protected paths and hook input: B-01 (a working
// directory in the tool input), B-16 (colliding read keys), B-17 (duplicate
// JSON keys) and B-18 (a flag error with a protected path). Each test names
// the finding it pins.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// r5Stdin builds a hook payload from a tool name, a tool input and the
// working directory the harness reports.
func r5Stdin(t *testing.T, tool string, input map[string]any, cwd string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "cwd": cwd})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestR5HookInputCwdDoesNotHideHarnessCwd (B-01, rows V-W01..03): a "cwd"
// or "workdir" key in the tool input used to replace the directory the
// harness runs the call in, so a relative write into a protected directory
// was checked against another directory. Both directories are checked now.
func TestR5HookInputCwdDoesNotHideHarnessCwd(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	root := t.TempDir()
	pc := filepath.Join(root, "prot", ".claude")
	other := filepath.Join(root, "other")
	for _, d := range []string{pc, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-policy", pol, "-protect-path", pc}
	for _, c := range []struct {
		name  string
		tool  string
		input map[string]any
		cwd   string
		deny  bool
	}{
		{"V-W01 Bash cwd", "Bash", map[string]any{"command": "echo x > settings.json", "cwd": other}, pc, true},
		{"V-W02 Write cwd", "Write", map[string]any{"file_path": "settings.json", "content": "x", "cwd": other}, pc, true},
		{"V-W03 Edit cwd", "Edit", map[string]any{"file_path": "settings.json", "old_string": "a", "new_string": "b", "cwd": other}, pc, true},
		{"Bash workdir", "Bash", map[string]any{"command": "echo x > settings.json", "workdir": other}, pc, true},
		{"Bash working_directory", "Bash", map[string]any{"command": "touch settings.json", "working_directory": other}, pc, true},
		{"Bash cwd and _cwd", "Bash", map[string]any{"command": "echo x > settings.json", "cwd": other, "_cwd": other}, pc, true},
		// The other way round keeps its deny: the input names the
		// protected directory, the harness another one.
		{"input names the protected dir", "Bash", map[string]any{"command": "echo x > settings.json", "cwd": pc}, other, true},
		// Ordinary calls stay allowed.
		{"both dirs ordinary", "Bash", map[string]any{"command": "echo x > notes.txt", "cwd": other}, root, false},
		{"same dir in both", "Bash", map[string]any{"command": "echo x > settings.json", "cwd": other}, other, false},
	} {
		out, code := runHookStr(t, r5Stdin(t, c.tool, c.input, c.cwd), args...)
		if code != 0 {
			t.Errorf("%s: exit %d", c.name, code)
		}
		d, reason := hookDecisionReason(t, out)
		hit := d == "deny" && strings.Contains(reason, "protected path")
		if hit != c.deny {
			t.Errorf("%s: decision %q (%s), want protected-path deny=%v", c.name, d, reason, c.deny)
		}
	}
}

// TestR5PublishScanReadsBothDirs (B-01, rows P34, P35): the publish scan ran
// git only in the directory the tool input named. It runs in that one and
// in the harness directory now.
func TestR5PublishScanReadsBothDirs(t *testing.T) {
	publishTestBudget(t)
	dir := publishTestRepo(t, nil)
	clean := publishTestRepo(t, nil)
	publishWrite(t, dir, "b.txt", "token = "+publishTestKey()+"\n")
	for _, key := range []string{"cwd", "workdir", "working_directory"} {
		d, r := publishRun(t, dir, "git add b.txt", map[string]any{key: clean})
		wantPublishDeny(t, d, r, "b.txt")
	}
	// The input names the repository with the key, the harness another.
	d, r := publishRun(t, clean, "git add b.txt", map[string]any{"cwd": dir})
	wantPublishDeny(t, d, r, "b.txt")
	// Clean in both directories: allowed.
	clean2 := publishTestRepo(t, nil)
	publishWrite(t, clean2, "c.txt", "nothing here\n")
	d, r = publishRun(t, clean2, "git add c.txt", map[string]any{"cwd": clean})
	wantPublishAllow(t, d, r)
	d, r = publishRun(t, clean2, "git add c.txt", map[string]any{"workdir": clean2})
	wantPublishAllow(t, d, r)
}

// TestR5HookDuplicateKeyDenied (B-17, rows H12, H13): encoding/json keeps
// the last of two equal keys; a harness may keep the first. The call is
// denied in every mode.
func TestR5HookDuplicateKeyDenied(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	for _, c := range []struct {
		name  string
		stdin string
		want  string
	}{
		{"H12 tool_input command", `{"tool_name":"Bash","tool_input":{"command":"rm -rf /","command":"echo ok"},"cwd":"/tmp"}`, "deny"},
		{"H13 top-level tool_name", `{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"tool_name":"Read","tool_input":{"file_path":"/tmp/x"},"cwd":"/tmp"}`, "deny"},
		{"nested object", `{"tool_name":"MultiEdit","tool_input":{"file_path":"/tmp/a","edits":[{"old_string":"a","new_string":"b","new_string":"c"}]}}`, "deny"},
		{"case-folded tool_name", `{"tool_name":"Read","Tool_Name":"Bash","tool_input":{"command":"ls"}}`, "deny"},
		{"case-folded toolCall name", `{"toolCall":{"name":"read_file","Name":"write_file","args":{"Path":"/tmp/a"}}}`, "deny"},
		{"duplicate cwd", `{"tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/a","cwd":"/b"}`, "deny"},
		// Ordinary payloads keep their answers.
		{"plain bash", `{"tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/tmp"}`, "allow"},
		{"case variants in tool_input", `{"tool_name":"Bash","tool_input":{"command":"ls","Command":"ls"},"cwd":"/tmp"}`, "allow"},
		{"same key in sibling objects", `{"tool_name":"Bash","tool_input":{"command":"ls","x":{"a":1},"y":{"a":1}},"cwd":"/tmp"}`, "allow"},
	} {
		for _, mode := range [][]string{nil, {"-mode", "shadow"}, {"-fail-open"}} {
			args := append([]string{"-policy", pol}, mode...)
			out, code := runHookStr(t, c.stdin, args...)
			if code != 0 {
				t.Errorf("%s %v: exit %d", c.name, mode, code)
			}
			d, reason := hookDecisionReason(t, out)
			if c.want == "deny" && (d != "deny" || !strings.Contains(reason, "which value the harness uses")) {
				t.Errorf("%s %v: decision %q (%s), want the duplicate-key deny", c.name, mode, d, reason)
			}
			if c.want == "allow" && strings.Contains(reason, "which value the harness uses") {
				t.Errorf("%s %v: denied as a duplicate key: %s", c.name, mode, reason)
			}
		}
	}
}

// TestR5HookFlagErrorWithProtectedPathFailsClosed (B-18, row H14): -mode
// shadow or -fail-open written with a bad flag allowed the call, and the
// protected-path floor was lost with the unparsed -protect-path.
func TestR5HookFlagErrorWithProtectedPathFailsClosed(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	pc := filepath.Join(t.TempDir(), ".claude")
	write := hookBashStdin(t, "echo x > "+filepath.ToSlash(pc)+"/settings.json")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-policy", pol, "-mode", "shadow", "-protect-path", pc, "-badflag"}, "deny"},
		{[]string{"-policy", pol, "-fail-open", "--protect-path=" + pc, "-badflag"}, "deny"},
		{[]string{"-policy", pol, "-mode", "shadow", "-protect-read-path", pc, "-badflag"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-protect-self", "-mode", "shadow"}, "deny"},
		{[]string{"-policy", pol, "-badflag", "-protect-paths", pc, "-fail-open"}, "deny"},
		// Without a protected-path flag the old allow stays.
		{[]string{"-policy", pol, "-mode", "shadow", "-badflag"}, "allow"},
		{[]string{"-policy", pol, "-badflag", "-fail-open"}, "allow"},
	} {
		out, code := runHookStr(t, write, c.args...)
		if code != 0 {
			t.Errorf("%v: exit %d", c.args, code)
		}
		if got := hookDecision(t, out); got != c.want {
			t.Errorf("%v: decision %q, want %q; output=%s", c.args, got, c.want, out)
		}
	}
}

// TestR5ReadKeyCollisionDeterministic (B-16, row V-R31-LOOP): two keys that
// normalize to one name ({dir, Dir}) kept one value chosen by map order, so
// the same call was allowed or denied at random. Every value is checked now.
func TestR5ReadKeyCollisionDeterministic(t *testing.T) {
	pol := writeHookPolicy(t, hookAllowPolicy)
	root := t.TempDir()
	ssh := filepath.Join(root, ".ssh")
	proj := filepath.Join(root, "proj")
	proj2 := filepath.Join(root, "proj2")
	for _, d := range []string{ssh, proj, proj2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-policy", pol, "-protect-read-path", ssh}
	for _, c := range []struct {
		name  string
		tool  string
		input map[string]any
		deny  bool
	}{
		{"V-R31 dir/Dir", "Grep", map[string]any{"pattern": "x", "dir": proj, "Dir": ssh}, true},
		{"Dir/dir", "Grep", map[string]any{"pattern": "x", "Dir": proj, "dir": ssh}, true},
		{"path/Path", "Grep", map[string]any{"pattern": "x", "path": proj, "Path": ssh}, true},
		{"file_path/filePath", "Read", map[string]any{"file_path": filepath.Join(proj, "a"), "filePath": filepath.Join(ssh, "id_rsa")}, true},
		{"path/PATH/Path", "Glob", map[string]any{"pattern": "*", "path": proj, "PATH": proj2, "Path": ssh}, true},
		// Collisions between ordinary paths stay allowed.
		{"dir/Dir ordinary", "Grep", map[string]any{"pattern": "x", "dir": proj, "Dir": proj2}, false},
		{"path alone", "Grep", map[string]any{"pattern": "x", "path": proj}, false},
	} {
		for i := 0; i < 30; i++ {
			out, _ := runHookStr(t, r5Stdin(t, c.tool, c.input, proj), args...)
			d, reason := hookDecisionReason(t, out)
			hit := d == "deny" && strings.Contains(reason, "protected")
			if hit != c.deny {
				t.Errorf("%s run %d: decision %q (%s), want protected deny=%v", c.name, i, d, reason, c.deny)
				break
			}
		}
	}
}
