package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifyRejectsPositionalArguments is AU-01. Go's flag package stops at
// the first argument that is not a flag, so `-allow-pruned true -expect-hash
// X` read only -allow-pruned and dropped -expect-hash, and `-allow-pruned
// false` set allow-pruned. tg verify now exits 2 on any positional argument.
func TestVerifyRejectsPositionalArguments(t *testing.T) {
	path := hookLogOf(t, 3)
	lines := readLines(t, path)
	writeLines(t, path, lines[:2]) // newest record deleted
	wrong := "sha256:" + strings.Repeat("0", 64)

	for name, args := range map[string][]string{
		"bool value then expect-hash": {"-file", path, "-allow-pruned", "true", "-expect-hash", wrong},
		"allow-pruned false":          {"-file", path, "-allow-pruned", "false"},
		"trailing file name":          {"-file", path, path},
		"file given as positional":    {path},
		"flag after a positional":     {"-file", path, "x", "-checkpoint-hash", wrong},
	} {
		t.Run(name, func(t *testing.T) {
			if code, _ := verifyReport(t, args...); code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
		})
	}

	// The same flags in the = form keep working.
	if code, rep := verifyReport(t, "-file", path, "-allow-pruned=true", "-expect-hash", wrong); code != 5 || rep.Intact {
		t.Fatalf("-allow-pruned=true with a wrong pin: exit %d %+v", code, rep)
	}
	if code, rep := verifyReport(t, "-file", path, "-allow-pruned=false"); code != 0 || !rep.Intact {
		t.Fatalf("-allow-pruned=false: exit %d %+v", code, rep)
	}
	if code, _ := verifyReport(t, "-file", path); code != 0 {
		t.Fatalf("plain verify: exit %d", code)
	}
}

// TestSubcommandsRejectPositionalArguments: every tg subcommand that takes no
// positional argument exits 2 on one, before it reads any input or changes a
// file. `tg protect claude -apply false` applied the change before.
func TestSubcommandsRejectPositionalArguments(t *testing.T) {
	pol := writeTmp(t, "p.yaml", covPolicy)
	calls := writeTmp(t, "c.jsonl", covCalls)
	call := writeTmp(t, "call.json", `{"tool_name":"issue_refund","parameters":{"amount":100}}`)
	// Keep protect hermetic: a build without the check applies the change,
	// and the managed root must then resolve inside the test directory.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	config := filepath.Join(home, ".claude", "settings.json")

	discard := func(run func() int) int {
		old, oldErr := os.Stdout, os.Stderr
		null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer null.Close()
		os.Stdout, os.Stderr = null, null
		defer func() { os.Stdout, os.Stderr = old, oldErr }()
		return run()
	}
	cases := map[string]func() int{
		"evaluate":  func() int { return cmdEvaluate([]string{"-policy", pol, "-call", call, "extra"}) },
		"simulate":  func() int { return cmdSimulate([]string{"-policy", pol, "-calls", calls, "-fail-on-deny", "false"}) },
		"coverage":  func() int { return cmdCoverage([]string{"-policy", pol, "-calls", calls, "-json", "false"}) },
		"lint":      func() int { return cmdLint([]string{"-policy", pol, "extra"}) },
		"benchmark": func() int { return cmdBenchmark([]string{"-trials", "1", "extra"}) },
		"protect": func() int {
			return runProtect([]string{"claude", "-config", config, "-apply", "false"}, io.Discard, io.Discard)
		},
		"status": func() int {
			return runProtectStatus([]string{"claude", "-config", config, "extra"}, io.Discard, io.Discard)
		},
		"unprotect": func() int {
			return runUnprotect([]string{"claude", "-config", config, "-apply", "false"}, io.Discard, io.Discard)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			if code := discard(run); code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			if _, err := os.Stat(config); !os.IsNotExist(err) {
				t.Fatalf("%s wrote %s: %v", name, config, err)
			}
		})
	}

	// The message names the argument and how to give a boolean its value.
	var errOut bytes.Buffer
	if code := runProtect([]string{"claude", "-config", config, "-apply", "false"}, io.Discard, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), `unexpected argument "false"`) || !strings.Contains(errOut.String(), "=") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}

	// Ordinary calls of the same commands still run.
	ok := map[string]func() int{
		"evaluate":  func() int { return cmdEvaluate([]string{"-policy", pol, "-call", call}) },
		"simulate":  func() int { return cmdSimulate([]string{"-policy", pol, "-calls", calls, "-fail-on-deny=false"}) },
		"coverage":  func() int { return cmdCoverage([]string{"-policy", pol, "-calls", calls, "-json=false"}) },
		"benchmark": func() int { return cmdBenchmark([]string{"-trials", "1"}) },
	}
	for name, run := range ok {
		if code := discard(run); code != 0 {
			t.Errorf("%s: exit %d, want 0", name, code)
		}
	}
}
