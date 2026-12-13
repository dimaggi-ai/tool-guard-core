package engine

import (
	"os"
	"path/filepath"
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
