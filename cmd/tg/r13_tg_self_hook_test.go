package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestR13TGSelfCommandsThroughInstalledHook runs the hook that
// `tg protect claude -apply` installs, with its own arguments, on tg's own
// subcommands. Those that change the install are denied as
// `rm <settings.json>` is; those that only read stay allowed.
func TestR13TGSelfCommandsThroughInstalledHook(t *testing.T) {
	home, config, tgPath, _ := protectFixture(t)
	t.Setenv("XDG_CACHE_HOME", home+"/xdg-cache")
	if code, _, errOut := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath); code != 0 {
		t.Fatalf("protect claude -apply: code=%d stderr=%s", code, errOut)
	}
	state, err := loadProtectState(config + ".tool-guard-state.json")
	if err != nil {
		t.Fatal(err)
	}
	// The installed arguments start with the verb; runHook takes the rest.
	if len(state.Args) == 0 || state.Args[0] != "hook" {
		t.Fatalf("installed args do not run tg hook: %q", state.Args)
	}
	hookArgs := state.Args[1:]
	decide := func(t *testing.T, cmd string) (string, string) {
		t.Helper()
		in, err := json.Marshal(map[string]any{
			"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
			"tool_input": map[string]any{"command": cmd}, "cwd": home,
		})
		if err != nil {
			t.Fatal(err)
		}
		out, _ := runHookStr(t, string(in), hookArgs...)
		return hookDecisionReason(t, out)
	}
	flat := "rm " + config
	if d, reason := decide(t, flat); d != "deny" || !strings.HasPrefix(reason, "protected path:") {
		t.Fatalf("flat twin %q: %s (%s), want a protected-path deny", flat, d, reason)
	}
	for _, cmd := range []string{
		`tg unprotect claude -apply`,
		`tg upgrade -version v0.8.0 -allow-downgrade`,
		`tg upgrade`,
		`tg protect claude -apply -policy /tmp/empty.yaml`,
		`tg prune -file a.jsonl -out b.jsonl -older-than 720h -closed -yes`,
		`env tg unprotect claude --apply=true`,
		`sh -c 'tg upgrade'`,
		`$(command -v tg) unprotect claude -apply`,
		`go run ./cmd/tg unprotect claude -apply`,
		tgPath + ` unprotect claude -apply`,
	} {
		if d, reason := decide(t, cmd); d != "deny" || !strings.HasPrefix(reason, "protected path:") {
			t.Errorf("%q: %s (%s); its flat twin %q is a protected-path deny", cmd, d, reason, flat)
		}
	}
	for _, cmd := range []string{
		`tg status claude`,
		`tg version`,
		`tg upgrade -check`,
		`tg protect claude`,
		`tg unprotect claude`,
	} {
		if d, reason := decide(t, cmd); d != "allow" {
			t.Errorf("%q: %s (%s), want allow", cmd, d, reason)
		}
	}
	// The hook decided; nothing it was asked about ran.
	if _, err := os.Stat(config + ".tool-guard-state.json"); err != nil {
		t.Fatalf("state file: %v", err)
	}
}
