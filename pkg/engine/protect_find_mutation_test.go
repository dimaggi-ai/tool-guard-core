package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A find that removes or changes what it finds (-delete, or -exec and its
// siblings running rm, shred, chmod, sed -i, ...) from a protected path or a
// directory above one changes the protected files.
func TestFindMutationReachesProtectedPath(t *testing.T) {
	root := t.TempDir()
	prot := filepath.Join(root, "prot")
	conf := filepath.Join(prot, ".claude")
	proj := filepath.Join(root, "proj")
	for _, d := range []string{conf, proj} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prefixes := []string{conf}

	cases := []struct {
		cmd, cwd string
		want     bool
	}{
		{"find " + prot + " -type f -exec rm {} +", proj, true},
		{"find " + prot + " -type f -exec rm {} \\;", proj, true},
		{"find " + prot + " -execdir rm {} +", proj, true},
		{"find " + prot + " -ok rm {} \\;", proj, true},
		{"find " + prot + " -okdir rm -f {} \\;", proj, true},
		{"find " + prot + " -exec shred -u {} +", proj, true},
		{"find " + prot + " -exec chmod 000 {} +", proj, true},
		{"find " + prot + " -exec sed -i s/a/b/ {} +", proj, true},
		{"find " + prot + " -exec env rm {} +", proj, true},
		{"find " + prot + " -exec truncate -s0 {} +", proj, true},
		{"find -L " + prot + " -name settings.json -delete", proj, true},
		{"find " + conf + " -delete", proj, true},
		{"find " + root + " -name '*.json' -exec rm {} +", proj, true},
		{"find . -type f -exec rm {} +", prot, true},
		{"find -delete", prot, true},
		{"find $D -exec rm {} +", proj, true},

		{"find " + prot + " -exec cat {} +", proj, false},
		{"find " + prot + " -name '*.json' -print", proj, false},
		{"find " + prot + " -exec grep -l x {} +", proj, false},
		{"find . -type f -exec rm {} +", proj, false},
		{"find . -name '*.pyc' -delete", proj, false},
		{"find " + proj + " -exec rm {} +", root, false},
	}
	for _, c := range cases {
		env := reviewEnv(t, "Bash", "shell", c.cwd, map[string]interface{}{"command": c.cmd, "cwd": c.cwd})
		got, why := ViolatesProtectedPaths(env, prefixes)
		if got != c.want {
			t.Errorf("%q (cwd %s): got %v (%s), want %v", c.cmd, c.cwd, got, why, c.want)
		}
	}
}

// On Windows the check also reads a command as a native shell does, with
// backslashes as path separators. A backslash before a shell operator is an
// escape in Git Bash, so `find C:\…\prot -exec rm {} \;` must be read with
// the path and the escaped ; together. Before the fix the native reading
// turned \; into /; and find had no end of -exec, so no reading saw the rm.
// The readings are checked here on any system, with the path in backslashes.
func TestWindowsNativeReadingKeepsEscapedOperators(t *testing.T) {
	root := t.TempDir()
	prot := filepath.Join(root, "prot")
	conf := filepath.Join(prot, ".claude")
	proj := filepath.Join(root, "proj")
	prefixes := []string{conf}
	native := strings.ReplaceAll(prot, "/", `\`)
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{"find " + native + ` -type f -exec rm {} \;`, true},
		{"find " + native + ` -ok rm {} \;`, true},
		{"find " + native + ` -okdir rm -f {} \;`, true},
		{"find " + native + ` -type f -exec rm {} +`, true},
		{"find " + native + ` -type f -exec cat {} \;`, false},
		{"echo " + native + ` \; ls`, false},
	} {
		got := false
		for _, text := range windowsNativeTexts(c.cmd) {
			if hit, _ := shellTouchesProtectedPOSIX(text, prefixes, 0, nil, []string{proj}); hit {
				got = true
			}
		}
		if got != c.want {
			t.Errorf("%q: got %v, want %v (readings %q)", c.cmd, got, c.want, windowsNativeTexts(c.cmd))
		}
	}
	// The separator reading stays: a native shell that splits at ; still
	// has its second command read.
	if !slices.ContainsFunc(windowsNativeTexts(`echo \; rm x`), func(s string) bool { return strings.Contains(s, "/;") }) {
		t.Errorf("the reading with \\; as /; is gone: %q", windowsNativeTexts(`echo \; rm x`))
	}
}
