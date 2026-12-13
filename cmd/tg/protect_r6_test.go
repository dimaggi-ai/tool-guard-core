package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Round-6 defects in tg protect / tg unprotect. Every test runs in
// protectFixture, which points HOME, USERPROFILE, XDG_CONFIG_HOME, APPDATA
// and LOCALAPPDATA at a temp dir and always passes -config, so no test reads
// or writes the real agent settings.

func unprotectTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runUnprotect(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// A protect, unprotect, edit, protect, unprotect cycle must end with the
// edit, not with the settings from before the first protect. unprotect leaves
// the pristine backup behind, and the second protect used to keep that stale
// backup, so the second exact restore rolled the user's settings back.
func TestReprotectAfterUnprotectDoesNotRestoreStaleBackup(t *testing.T) {
	for _, edit := range []string{
		`{"theme": "light"}`,
		`{"theme": "dark", "permissions": {"allow": ["Bash(go test:*)"]}}`,
		`{}`,
		`{"hooks": {"PreToolUse": [{"matcher": "Read", "hooks": [{"type": "command", "command": "other-hook"}]}]}}`,
	} {
		t.Run(edit, func(t *testing.T) {
			_, config, tgPath, original := protectFixture(t)
			args := []string{"claude", "-apply", "-config", config, "-tg", tgPath}
			if code, _, errOut := runProtectTest(t, args...); code != 0 {
				t.Fatal(errOut)
			}
			if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
				t.Fatal(errOut)
			}
			if err := os.WriteFile(config, []byte(edit+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if code, _, errOut := runProtectTest(t, args...); code != 0 {
				t.Fatal(errOut)
			}
			if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
				t.Fatal(errOut)
			}
			got, err := os.ReadFile(config)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != edit+"\n" {
				t.Fatalf("second unprotect restored %q, want the edited settings %q", got, edit+"\n")
			}
			// The first install's pristine copy is not thrown away.
			if previous, err := os.ReadFile(config + ".tool-guard.bak.previous"); err != nil || !bytes.Equal(previous, original) {
				t.Fatalf("older backup not kept as .previous: err=%v got=%s", err, previous)
			}
		})
	}
}

// When the state file is lost while the hook is still installed, the
// settings protect reads are not pristine: they hold the managed hook. An
// exact restore of such a backup would report success and leave the hook in
// place, so unprotect must strip the hook instead.
func TestProtectWithLostStateDoesNotTrustHookedSettingsAsPristine(t *testing.T) {
	_, config, tgPath, original := protectFixture(t)
	args := []string{"claude", "-apply", "-config", config, "-tg", tgPath}
	if code, _, errOut := runProtectTest(t, args...); code != 0 {
		t.Fatal(errOut)
	}
	if err := os.Remove(config + ".tool-guard-state.json"); err != nil {
		t.Fatal(err)
	}
	for _, removeBackup := range []bool{false, true} {
		if removeBackup {
			if err := os.Remove(config + ".tool-guard.bak"); err != nil {
				t.Fatal(err)
			}
		}
		if code, _, errOut := runProtectTest(t, args...); code != 0 {
			t.Fatal(errOut)
		}
		if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
			t.Fatal(errOut)
		}
		got, _ := os.ReadFile(config)
		if bytes.Contains(got, []byte(managedAgent)) {
			t.Fatalf("removeBackup=%v: unprotect left the managed hook: %s", removeBackup, got)
		}
		if !bytes.Contains(got, []byte("existing-hook")) || !bytes.Contains(got, []byte(`"theme"`)) {
			t.Fatalf("removeBackup=%v: unprotect lost user settings: %s", removeBackup, got)
		}
		if !removeBackup {
			if backup, _ := os.ReadFile(config + ".tool-guard.bak"); !bytes.Equal(backup, original) {
				t.Fatalf("pristine backup overwritten by hooked settings: %s", backup)
			}
		}
		// Reinstall for the next round.
		if code, _, errOut := runProtectTest(t, args...); code != 0 {
			t.Fatal(errOut)
		}
		if err := os.Remove(config + ".tool-guard-state.json"); err != nil {
			t.Fatal(err)
		}
	}
}

// unprotect on drifted settings rewrote hooks.PreToolUse as null when the
// managed group was the only one, and the next protect then failed with
// "hooks.PreToolUse must be an array". A null left by an older tg must also
// be accepted.
func TestUnprotectDriftDoesNotLeaveNullPreToolUse(t *testing.T) {
	for _, settings := range []string{
		`{"theme": "dark"}`,
		`{"theme": "dark", "hooks": {}}`,
		`{"theme": "dark", "hooks": {"PreToolUse": []}}`,
		`{"theme": "dark", "hooks": {"PostToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "post"}]}]}}`,
	} {
		t.Run(settings, func(t *testing.T) {
			_, config, tgPath, _ := protectFixture(t)
			if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"claude", "-apply", "-config", config, "-tg", tgPath}
			if code, _, errOut := runProtectTest(t, args...); code != 0 {
				t.Fatal(errOut)
			}
			_, _, root, err := readJSONConfig(config)
			if err != nil {
				t.Fatal(err)
			}
			root["post_install_setting"] = "drift"
			drifted, _ := json.MarshalIndent(root, "", "  ")
			if err := os.WriteFile(config, drifted, 0o600); err != nil {
				t.Fatal(err)
			}
			if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
				t.Fatal(errOut)
			}
			got, _ := os.ReadFile(config)
			if bytes.Contains(got, []byte("null")) {
				t.Fatalf("unprotect wrote a null: %s", got)
			}
			if code, _, errOut := runProtectTest(t, args...); code != 0 {
				t.Fatalf("re-protect after drift unprotect failed: %s", errOut)
			}
		})
	}
	for _, settings := range []string{
		`{"hooks": {"PreToolUse": null}}`,
		`{"hooks": null}`,
	} {
		t.Run("legacy "+settings, func(t *testing.T) {
			_, config, tgPath, _ := protectFixture(t)
			if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
				t.Fatal(err)
			}
			if code, _, errOut := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath); code != 0 {
				t.Fatalf("protect of %s failed: %s", settings, errOut)
			}
			if got, _ := os.ReadFile(config); !bytes.Contains(got, []byte(managedAgent)) {
				t.Fatalf("hook not installed: %s", got)
			}
		})
	}
}

// Settings that are valid JSON but not an object must be refused without a
// panic and without touching the file.
func TestProtectRejectsNonObjectSettings(t *testing.T) {
	for _, settings := range []string{"null", "[]", `"text"`, "42", "true", "{} {}", "// comment\n{}"} {
		t.Run(settings, func(t *testing.T) {
			_, config, tgPath, _ := protectFixture(t)
			if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, apply := range []string{"-apply=false", "-apply"} {
				code, _, errOut := runProtectTest(t, "claude", apply, "-config", config, "-tg", tgPath)
				if code != 1 {
					t.Fatalf("%s code=%d, want 1; stderr=%s", apply, code, errOut)
				}
			}
			if got, _ := os.ReadFile(config); string(got) != settings {
				t.Fatalf("settings changed to %q", got)
			}
			if _, err := os.Stat(config + ".tool-guard-state.json"); !os.IsNotExist(err) {
				t.Fatalf("state written for rejected settings: %v", err)
			}
		})
	}
}

// Numbers outside the float64 range of exact integers must survive protect
// and a drifted unprotect unchanged.
func TestProtectKeepsLargeIntegersExact(t *testing.T) {
	_, config, tgPath, _ := protectFixture(t)
	settings := `{"big": 9007199254740993, "neg": -9223372036854775807, "frac": 0.1, "exp": 1e400}`
	if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath); code != 0 {
		t.Fatal(errOut)
	}
	installed, _ := os.ReadFile(config)
	for _, want := range []string{"9007199254740993", "-9223372036854775807", "0.1", "1e400"} {
		if !bytes.Contains(installed, []byte(want)) {
			t.Fatalf("protect changed number %s: %s", want, installed)
		}
	}
	// Drift, then a targeted unprotect re-encodes the settings.
	drifted := bytes.Replace(installed, []byte(`"frac"`), []byte(`"drift": 1, "frac"`), 1)
	if err := os.WriteFile(config, drifted, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
		t.Fatal(errOut)
	}
	cleaned, _ := os.ReadFile(config)
	for _, want := range []string{"9007199254740993", "-9223372036854775807", "0.1", "1e400"} {
		if !bytes.Contains(cleaned, []byte(want)) {
			t.Fatalf("unprotect changed number %s: %s", want, cleaned)
		}
	}
}

// A settings file that is a symlink (a dotfile manager's link) must stay a
// symlink: protect and unprotect write through it to the target instead of
// replacing the link with a detached regular file.
func TestProtectWritesThroughSymlinkedSettings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	home, config, tgPath, original := protectFixture(t)
	target := filepath.Join(home, "dotfiles", "claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, original, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	// A relative link, as GNU stow writes them.
	rel, err := filepath.Rel(filepath.Dir(config), target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, config); err != nil {
		t.Fatal(err)
	}
	assertLink := func(stage string) {
		t.Helper()
		info, err := os.Lstat(config)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s: settings link replaced by a regular file (err=%v)", stage, err)
		}
	}
	args := []string{"claude", "-apply", "-config", config, "-tg", tgPath}
	if code, _, errOut := runProtectTest(t, args...); code != 0 {
		t.Fatal(errOut)
	}
	assertLink("protect")
	if got, _ := os.ReadFile(target); !bytes.Contains(got, []byte(managedAgent)) {
		t.Fatalf("link target does not carry the hook: %s", got)
	}
	var statusOut, statusErr bytes.Buffer
	if code := runProtectStatus([]string{"claude", "-config", config}, &statusOut, &statusErr); code != 0 || !strings.Contains(statusOut.String(), `"drifted":false`) {
		t.Fatalf("status code=%d out=%s err=%s", code, statusOut.String(), statusErr.String())
	}
	if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
		t.Fatal(errOut)
	}
	assertLink("unprotect")
	if got, _ := os.ReadFile(target); !bytes.Equal(got, original) {
		t.Fatalf("exact restore through the link failed: %s", got)
	}
	// Drifted removal goes through the link too.
	if code, _, errOut := runProtectTest(t, args...); code != 0 {
		t.Fatal(errOut)
	}
	_, _, root, _ := readJSONConfig(config)
	root["drift"] = true
	drifted, _ := json.Marshal(root)
	if err := os.WriteFile(target, drifted, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := unprotectTest(t, "claude", "-apply", "-config", config); code != 0 {
		t.Fatal(errOut)
	}
	assertLink("drifted unprotect")
	if got, _ := os.ReadFile(target); bytes.Contains(got, []byte(managedAgent)) || !bytes.Contains(got, []byte("drift")) {
		t.Fatalf("drifted unprotect through the link: %s", got)
	}
}

// -refresh-policy rewrites the managed baseline. It must not overwrite a
// policy the operator supplied with -policy on an earlier install (pinned in
// the state), and it must not be silently ignored next to -policy.
func TestRefreshPolicyLeavesOperatorPolicyAlone(t *testing.T) {
	home, config, tgPath, _ := protectFixture(t)
	custom := filepath.Join(home, "my-policies", "team.yaml")
	if err := os.MkdirAll(filepath.Dir(custom), 0o700); err != nil {
		t.Fatal(err)
	}
	policyText := []byte(codingAgentStarterPolicy(home, filepath.Join(home, "managed")) + "# team edit\n")
	if err := os.WriteFile(custom, policyText, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath, "-policy", custom); code != 0 {
		t.Fatal(errOut)
	}

	code, _, errOut := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath, "-policy", custom, "-refresh-policy")
	if code != 2 || !strings.Contains(errOut, "-refresh-policy") {
		t.Fatalf("-refresh-policy with -policy: code=%d stderr=%s, want 2", code, errOut)
	}

	// Re-protect without -policy pins the operator's file from the state.
	for _, extra := range [][]string{nil, {"-refresh-policy"}} {
		args := append([]string{"claude", "-apply", "-config", config, "-tg", tgPath}, extra...)
		code, _, errOut := runProtectTest(t, args...)
		if code != 0 {
			t.Fatalf("args=%v code=%d stderr=%s", extra, code, errOut)
		}
		if got, _ := os.ReadFile(custom); !bytes.Equal(got, policyText) {
			t.Fatalf("args=%v: operator policy rewritten:\n%s", extra, got)
		}
		if _, err := os.Stat(custom + ".previous"); !os.IsNotExist(err) {
			t.Fatalf("args=%v: operator policy moved to .previous", extra)
		}
		if strings.Contains(errOut, "differs from the baseline") {
			t.Fatalf("args=%v: operator policy reported as a stale baseline: %s", extra, errOut)
		}
	}

	// A pinned operator policy that disappeared is an error, not a fresh
	// baseline written under the operator's file name.
	if err := os.Remove(custom); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath); code != 1 {
		t.Fatalf("missing pinned policy: code=%d, want 1", code)
	}
	if _, err := os.Stat(custom); !os.IsNotExist(err) {
		t.Fatal("starter written under the operator's policy name")
	}
}

// The managed baseline itself is still refreshed on request, including one
// pinned from the state.
func TestRefreshPolicyReplacesManagedBaseline(t *testing.T) {
	_, config, tgPath, _ := protectFixture(t)
	args := []string{"claude", "-apply", "-config", config, "-tg", tgPath}
	if code, _, errOut := runProtectTest(t, args...); code != 0 {
		t.Fatal(errOut)
	}
	state, err := loadProtectState(config + ".tool-guard-state.json")
	if err != nil {
		t.Fatal(err)
	}
	starter, _ := os.ReadFile(state.PolicyPath)
	edited := append(append([]byte{}, starter...), []byte("# local edit\n")...)
	if err := os.WriteFile(state.PolicyPath, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runProtectTest(t, args...)
	if code != 0 || !strings.Contains(errOut, "differs from the baseline") {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if got, _ := os.ReadFile(state.PolicyPath); !bytes.Equal(got, edited) {
		t.Fatal("edited baseline replaced without -refresh-policy")
	}
	code, _, errOut = runProtectTest(t, append(args, "-refresh-policy")...)
	if code != 0 || !strings.Contains(errOut, "replaced the baseline policy") {
		t.Fatalf("refresh code=%d stderr=%s", code, errOut)
	}
	if got, _ := os.ReadFile(state.PolicyPath); !bytes.Equal(got, starter) {
		t.Fatal("baseline not refreshed")
	}
	if got, _ := os.ReadFile(state.PolicyPath + ".previous"); !bytes.Equal(got, edited) {
		t.Fatal("edited baseline not kept as .previous")
	}
}

// status reported "protected": true, exit 0, for any hook that carried the
// managed -agent-id marker, so an entry whose command, policy or matcher had
// been changed (or a file with hooks switched off) still passed as intact.
// Edits elsewhere in the file must stay "protected" with "drifted": true.
func TestProtectStatusChecksTheInstalledHookItself(t *testing.T) {
	type mutate func(root map[string]any, hook map[string]any, group map[string]any)
	setArg := func(flag, value string) mutate {
		return func(_ map[string]any, hook map[string]any, _ map[string]any) {
			args := hook["args"].([]any)
			for i := 0; i+1 < len(args); i++ {
				if args[i] == flag {
					args[i+1] = value
				}
			}
		}
	}
	cases := []struct {
		name      string
		change    mutate
		protected bool
	}{
		{"command replaced", func(_, hook, _ map[string]any) { hook["command"] = "/bin/true" }, false},
		{"policy replaced", setArg("-policy", "/tmp/allow-everything.yaml"), false},
		{"audit log moved", setArg("-audit-log", "/dev/null"), false},
		{"protect-self dropped", func(_, hook, _ map[string]any) {
			args := hook["args"].([]any)
			kept := []any{}
			for _, a := range args {
				if a != "-protect-self" {
					kept = append(kept, a)
				}
			}
			hook["args"] = kept
		}, false},
		{"matcher narrowed", func(_, _, group map[string]any) { group["matcher"] = "Read" }, false},
		{"hooks disabled", func(root, _, _ map[string]any) { root["disableAllHooks"] = true }, false},
		{"type changed", func(_, hook, _ map[string]any) { hook["type"] = "prompt" }, false},
		// Ordinary edits: still protected.
		{"unrelated setting", func(root, _, _ map[string]any) { root["theme"] = "light" }, true},
		{"timeout raised", func(_, hook, _ map[string]any) { hook["timeout"] = 30 }, true},
		{"matcher star", func(_, _, group map[string]any) { group["matcher"] = "*" }, true},
		{"hooks enabled explicitly", func(root, _, _ map[string]any) { root["disableAllHooks"] = false }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, config, tgPath, _ := protectFixture(t)
			if code, _, errOut := runProtectTest(t, "claude", "-apply", "-config", config, "-tg", tgPath); code != 0 {
				t.Fatal(errOut)
			}
			_, _, root, err := readJSONConfig(config)
			if err != nil {
				t.Fatal(err)
			}
			var hook, group map[string]any
			for _, g := range root["hooks"].(map[string]any)["PreToolUse"].([]any) {
				gm := g.(map[string]any)
				for _, h := range gm["hooks"].([]any) {
					if hm := h.(map[string]any); isManagedClaudeHook(hm) {
						hook, group = hm, gm
					}
				}
			}
			if hook == nil {
				t.Fatal("managed hook not found")
			}
			tc.change(root, hook, group)
			edited, _ := json.MarshalIndent(root, "", "  ")
			if err := os.WriteFile(config, edited, 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := runProtectStatus([]string{"claude", "-config", config}, &stdout, &stderr)
			wantCode := 3
			if tc.protected {
				wantCode = 0
			}
			if code != wantCode {
				t.Fatalf("status code=%d, want %d; out=%s err=%s", code, wantCode, stdout.String(), stderr.String())
			}
			want := `"protected":false`
			if tc.protected {
				want = `"protected":true`
			}
			if !strings.Contains(stdout.String(), want) || !strings.Contains(stdout.String(), `"drifted":true`) {
				t.Fatalf("status=%s, want %s and drifted", stdout.String(), want)
			}
		})
	}
}
