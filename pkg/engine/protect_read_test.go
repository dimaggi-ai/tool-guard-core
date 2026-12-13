package engine

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func readEnv(tool string, params string, cwd string) *domain.ActionEnvelope {
	return &domain.ActionEnvelope{
		ToolName:   tool,
		ToolGroup:  "filesystem",
		AgentID:    "agent",
		OrgID:      "org",
		Cwd:        cwd,
		Parameters: json.RawMessage(params),
	}
}

// TestViolatesProtectedReadPaths_ToolNames is the coverage table for the read
// floor: every read-shaped tool whose parameters name a protected path is
// denied, and a writer is left to the write primitive (so adding the read flag
// cannot double-count or change what -protect-path already decided).
func TestViolatesProtectedReadPaths_ToolNames(t *testing.T) {
	root := t.TempDir()
	guarded := filepath.Join(root, "guard")
	// The paths go into JSON text: a Windows path needs its backslashes
	// escaped, or the parameters do not parse.
	jg, jr := strings.ReplaceAll(guarded, `\`, `\\`), strings.ReplaceAll(root, `\`, `\\`)
	cases := []struct {
		tool   string
		params string
		want   bool
	}{
		{"read", `{"file_path":"` + jg + `/id_rsa"}`, true},
		{"read_file", `{"path":"` + jg + `/config"}`, true},
		{"grep", `{"pattern":"token","path":"` + jg + `"}`, true},
		{"glob", `{"pattern":"` + jg + `/**"}`, true},
		{"ls", `{"path":"` + jg + `"}`, true},
		{"search_files", `{"path":"` + jg + `/","regex":"x"}`, true},
		{"read_many_files", `{"paths":["` + jg + `/a"]}`, true},
		{"read", `{"file_path":"` + jr + `/safe.txt"}`, false},
		// A writer is the write primitive's business; the read floor must not
		// be the only thing standing between it and the path.
		{"write", `{"file_path":"` + jg + `/x"}`, false},
		{"some_unknown_tool", `{"file_path":"` + jg + `/x"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			hit, reason := ViolatesProtectedReadPaths(readEnv(tc.tool, tc.params, root), []string{guarded})
			if hit != tc.want {
				t.Fatalf("hit=%v want=%v reason=%q", hit, tc.want, reason)
			}
			if hit && !strings.Contains(reason, "-protect-read-path") {
				t.Fatalf("reason must name the flag that produced it, got %q", reason)
			}
		})
	}
}

// TestViolatesProtectedReadPaths_Shell: the shell arm is a text rule — a
// command that NAMES a protected path is denied, because the detector cannot
// prove an interpreter one-liner or an unusual flag pair does not open it. That
// is why the flag's prefixes must stay narrow; the doc says so.
func TestViolatesProtectedReadPaths_Shell(t *testing.T) {
	root := t.TempDir()
	guarded := filepath.Join(root, "guard")
	shell := func(cmd string) *domain.ActionEnvelope {
		e := readEnv("bash", `{"command":`+mustQuote(cmd)+`}`, root)
		e.ToolGroup = "shell"
		return e
	}
	cases := []struct {
		cmd  string
		want bool
	}{
		{"cat " + guarded + "/id_rsa", true},
		{"rg secret " + guarded, true},
		{"python3 -c \"open('" + guarded + "/id_rsa').read()\"", true},
		{"cat '" + guarded + "/id_rsa'", true},
		{"ls " + root + "/safe", false},
		{"echo nothing to see", false},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			hit, reason := ViolatesProtectedReadPaths(shell(tc.cmd), []string{guarded})
			if hit != tc.want {
				t.Fatalf("hit=%v want=%v reason=%q", hit, tc.want, reason)
			}
		})
	}
}

// TestViolatesProtectedReadPaths_RelativeUsesCallerCwd: the read floor must
// place a relative target where the agent is, using the envelope's reported
// cwd, not the directory the guard process happens to run in.
func TestViolatesProtectedReadPaths_RelativeUsesCallerCwd(t *testing.T) {
	root := t.TempDir()
	guarded := filepath.Join(root, "guard")
	hit, _ := ViolatesProtectedReadPaths(readEnv("read", `{"file_path":"sub/id_rsa"}`, guarded), []string{guarded})
	if !hit {
		t.Fatal("a relative read under the caller's cwd must be caught")
	}
	// The same call reported from a different cwd is not under the prefix.
	if hit, _ = ViolatesProtectedReadPaths(readEnv("read", `{"file_path":"sub/id_rsa"}`, root), []string{guarded}); hit {
		t.Fatal("the same relative path from another cwd must not be caught")
	}
}

// TestViolatesProtectedReadPaths_NoFlagIsNoOp pins that the read floor is
// purely opt-in: without prefixes it changes nothing, so an existing
// -protect-path install keeps its exact behaviour.
func TestViolatesProtectedReadPaths_NoFlagIsNoOp(t *testing.T) {
	root := t.TempDir()
	if hit, _ := ViolatesProtectedReadPaths(readEnv("read", `{"file_path":"`+root+`/x"}`, root), nil); hit {
		t.Fatal("no prefixes must be a no-op")
	}
	// And the write primitive still lets a read of a protected path through,
	// which is the reason this separate flag exists at all.
	hit, _ := ViolatesProtectedPaths(readEnv("read", `{"file_path":"`+root+`/x"}`, root), []string{root})
	if hit {
		t.Fatal("the write primitive must keep exempting read-only tool names")
	}
}

func mustQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
