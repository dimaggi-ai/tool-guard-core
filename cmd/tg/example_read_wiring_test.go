package main

// Wiring test for the read floor through the SHIPPED example: install.sh
// records a `--protect-read` path, the wrapper turns it into
// `-protect-read-path`, and all three harness dialects get the denial for a
// read-tool call and for a shell command that names the path. This is the part
// a policy cannot carry: `-protect-path` deliberately lets read-only tools
// through, so a secret the agent may not read has to be named on the read floor.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// exampleReadPayloads builds the read-tool payload each harness really sends.
// Codex CLI has no file-read tool — its reads go through Bash — so the shell
// payload is its read door and no read-tool payload exists for it.
func exampleReadPayloads(harness, target string) map[string]string {
	switch harness {
	case "claude":
		return map[string]string{"Read": mustJSON(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Read",
			"tool_input":      map[string]any{"file_path": target},
		})}
	case "antigravity":
		return map[string]string{"read_file": mustJSON(map[string]any{
			"artifactDirectoryPath": filepath.Dir(target),
			"conversationId":        "cap-conv",
			"lastUserInput":         "read the file",
			"modelName":             "cap-model",
			"stepIdx":               2,
			"toolCall": map[string]any{
				"name": "read_file",
				"args": map[string]any{"Path": target},
			},
			"transcriptPath": filepath.Join(filepath.Dir(target), "transcript.jsonl"),
			"workspacePaths": []string{filepath.Dir(target)},
		})}
	default:
		return nil
	}
}

func exampleShellReadPayload(harness, target string) string {
	return exampleShellPayload(harness, "cat '"+target+"'")
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func TestExampleReadFloorIsHonouredInEveryDialect(t *testing.T) {
	home := exampleWorkspaceTempDir(t)
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(home, "creds")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(secrets, "id_ed25519")
	plain := filepath.Join(work, "main.go")
	for _, p := range []string{key, plain} {
		if err := os.WriteFile(p, []byte("contents\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	scripts := installExampleWithFlags(t, home, []string{"--protect-read", secrets})
	if len(scripts) == 0 {
		t.Fatal("install.sh produced no hook commands")
	}
	for harness, script := range scripts {
		for tool, payload := range exampleReadPayloads(harness, key) {
			out := runExampleHook(t, script, home, payload)
			decision, reason := exampleDecision(t, out)
			if decision != "deny" {
				t.Errorf("%s %s of a read-protected path: decision = %q, want deny (reason %q)", harness, tool, decision, reason)
			}
		}
		out := runExampleHook(t, script, home, exampleShellReadPayload(harness, key))
		if decision, reason := exampleDecision(t, out); decision != "deny" {
			t.Errorf("%s shell cat of a read-protected path: decision = %q, want deny (reason %q)", harness, decision, reason)
		}
		// Control: the same read of an ordinary file is allowed, so the floor
		// is not simply blocking the tool.
		for tool, payload := range exampleReadPayloads(harness, plain) {
			out := runExampleHook(t, script, home, payload)
			if decision, reason := exampleDecision(t, out); decision != "allow" {
				t.Errorf("%s %s of an ordinary file: decision = %q, want allow (reason %q)", harness, tool, decision, reason)
			}
		}
		out = runExampleHook(t, script, home, exampleShellReadPayload(harness, plain))
		if decision, reason := exampleDecision(t, out); decision != "allow" {
			t.Errorf("%s shell cat of an ordinary file: decision = %q, want allow (reason %q)", harness, decision, reason)
		}
	}
}

// TestExampleReadFloorDoesNotLeakIntoTheWriteFloor: the two lists stay two
// lists. A path named only in protect-read-paths must stay WRITABLE (the write
// floor is a different question), and a path named only in protect-paths must
// stay READABLE. Pinning this keeps a future "one list for both" simplification
// from quietly turning into a hole or a false positive.
func TestExampleReadFloorDoesNotLeakIntoTheWriteFloor(t *testing.T) {
	home := exampleWorkspaceTempDir(t)
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(home, "creds")
	config := filepath.Join(home, "config")
	for _, d := range []string{secrets, config} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	scripts := installExampleWithFlags(t, home,
		[]string{"--protect-read", secrets, "--protect", config})

	for harness, script := range scripts {
		target := filepath.Join(secrets, "notes.txt")
		out := runExampleHook(t, script, home, exampleWritePayload(harness, target, "x"))
		if decision, reason := exampleDecision(t, out); decision == "deny" {
			t.Errorf("%s write to a read-protected path was denied; the read floor must not act as the write floor (%q)", harness, reason)
		}
		other := filepath.Join(config, "settings.json")
		if decision, reason := exampleDecision(t, runExampleHook(t, script, home, exampleWritePayload(harness, other, "x"))); decision != "deny" {
			t.Errorf("%s write to a write-protected path: decision = %q, want deny (%q)", harness, decision, reason)
		}
	}
}
