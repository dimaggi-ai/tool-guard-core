package main

import (
	"bytes"
	"testing"
	"time"
)

// -h prints the flags and exits 0 on every verb, as it already did on the
// verbs whose flag sets use ExitOnError; a real usage error still exits 2.
func TestHelpExitsZeroAndUsageErrorsExitTwo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", home+"/xdg")
	var out, errOut bytes.Buffer
	verbs := map[string]func([]string) int{
		"protect":   func(a []string) int { return runProtect(a, &out, &errOut) },
		"unprotect": func(a []string) int { return runUnprotect(a, &out, &errOut) },
		"status":    func(a []string) int { return runProtectStatus(a, &out, &errOut) },
		"export":    func(a []string) int { return runExport(a, &out, &errOut) },
		"prune":     func(a []string) int { return runPrune(a, &out, &errOut, time.Now()) },
		"verify":    cmdVerify,
	}
	for verb, run := range verbs {
		helps := [][]string{{"-h"}, {"-help"}, {"--help"}}
		if verb == "protect" || verb == "unprotect" {
			helps = append(helps, []string{"claude", "-h"})
		}
		for _, args := range helps {
			errOut.Reset()
			if code := run(args); code != 0 {
				t.Errorf("%s %v: code=%d, want 0", verb, args, code)
			}
			// verify writes its usage to os.Stderr, not to errOut.
			if verb != "verify" && !bytes.Contains(errOut.Bytes(), []byte("Usage")) {
				t.Errorf("%s %v printed no usage: %s", verb, args, errOut.String())
			}
		}
		for _, args := range [][]string{{"-no-such-flag"}, {"claude", "-no-such-flag"}, {"-apply", "x"}} {
			if verb == "status" && args[0] == "claude" {
				args = args[1:]
			}
			if code := run(args); code != 2 {
				t.Errorf("%s %v: code=%d, want 2", verb, args, code)
			}
		}
	}
}

// -trials 0 or below is a usage error; a negative count used to panic.
func TestBenchmarkRejectsNonPositiveTrials(t *testing.T) {
	for _, trials := range []string{"-1", "0", "-9223372036854775808"} {
		if code := cmdBenchmark([]string{"-trials", trials}); code != 2 {
			t.Errorf("-trials %s: code=%d, want 2", trials, code)
		}
	}
	if code := cmdBenchmark([]string{"-trials", "3"}); code != 0 {
		t.Errorf("-trials 3: code=%d, want 0", code)
	}
}

func TestPercentileUSSortsAndIndexes(t *testing.T) {
	samples := []time.Duration{5 * time.Microsecond, 1 * time.Microsecond, 4 * time.Microsecond, 2 * time.Microsecond, 3 * time.Microsecond}
	for p, want := range map[float64]int64{0: 1, 0.5: 3, 0.99: 4, 1: 5} {
		if got := percentileUS(samples, p); got != want {
			t.Errorf("p=%v got %d want %d", p, got, want)
		}
	}
	if samples[0] != 5*time.Microsecond {
		t.Error("percentileUS sorted the caller's slice")
	}
	if got := percentileUS(nil, 0.5); got != 0 {
		t.Errorf("empty: %d", got)
	}
}
