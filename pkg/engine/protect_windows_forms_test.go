//go:build windows

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// windowsForms returns a protected directory and an ordinary one under a
// new temp directory, each in three spellings: the native form (C:\x), the
// forward-slash form (C:/x) and the form of MSYS and Git Bash (/c/x).
type windowsForm struct{ native, slash, msys string }

func newWindowsForm(p string) windowsForm {
	s := filepath.ToSlash(p)
	return windowsForm{native: p, slash: s, msys: "/" + strings.ToLower(s[:1]) + s[2:]}
}

func windowsFormDirs(t *testing.T) (prot, other windowsForm) {
	t.Helper()
	root := t.TempDir()
	pc := filepath.Join(root, "prot", ".claude")
	od := filepath.Join(root, "other")
	for _, d := range []string{pc, od} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pc, "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return newWindowsForm(pc), newWindowsForm(od)
}

func TestWindowsLiteralDriveChange(t *testing.T) {
	root := filepath.Join(t.TempDir(), "temp", "tools")
	for _, name := range []string{"protected", "other"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	prefixes := []string{filepath.Join(root, "protected")}
	for _, name := range []string{"protected", "other"} {
		cmd := "cd '" + filepath.Join(root, name) + "' && touch settings.json"
		if hit, why := ViolatesProtectedPaths(envCmd("bash", cmd), prefixes); hit != (name == "protected") {
			t.Errorf("%q: hit=%v, reason=%s", cmd, hit, why)
		}
	}
}

// TestWindowsPathFormsReachProtectedWrite: a write into a protected
// directory is found in every Windows spelling of the path and through every
// way a shell command carries a directory: a plain operand, a variable set
// by an assignment, export, declare or env, a working directory set by cd,
// env -C, sudo -D or git -C, a wrapper program, a temp file name made by
// mktemp, an rsync destination with a drive, tar -P and a loop body.
// The same commands into an ordinary directory stay allowed, except those
// marked "!": a quoted or exported variable, rsync and sudo -D fail closed on
// every system, which is not what this test is about.
func TestWindowsPathFormsReachProtectedWrite(t *testing.T) {
	prot, other := windowsFormDirs(t)
	prefixes := []string{prot.native}
	shapes := []string{
		`echo x > '{N}\settings.json'`,
		`echo x > "{N}\settings.json"`,
		`echo x > {S}/settings.json`,
		`echo x > {M}/settings.json`,
		`rm -rf {M}`,
		`rm -rf '{N}'`,
		`cp a.json {S}/settings.json`,
		`V={S}; echo x > "$V/settings.json"`,
		`!V='{N}'; echo x > "$V\settings.json"`,
		`!export V={S}; echo x > "$V/settings.json"`,
		`!declare -x V={M}; cp a "$V/x"`,
		`!env V={S} sh -c 'echo x > "$V/settings.json"'`,
		`cd {S} && echo x > settings.json`,
		`cd '{N}' && touch settings.json`,
		`cd {M} && touch settings.json`,
		`env -C {S} touch settings.json`,
		`!sudo -D {S} touch settings.json`,
		`git -C {S} checkout -- .`,
		`sudo cp a {S}/x`,
		`nice -n 5 cp a '{N}\x'`,
		`timeout 5 tee {M}/x`,
		`echo a | xargs cp -t {S}`,
		`T=$(mktemp -p {S}); echo x > "$T"`,
		`T=$(mktemp --tmpdir={S} x.XXXX); echo x > "$T"`,
		`!rsync -a src/ {S}/`,
		`for f in a b; do cp $f "{N}\out-$f"; done`,
		"cat > {S}/x <<'EOF'\nbody\nEOF",
	}
	for _, sh := range shapes {
		sh, hitOnly := strings.CutPrefix(sh, "!")
		cmd := strings.NewReplacer("{N}", prot.native, "{S}", prot.slash, "{M}", prot.msys).Replace(sh)
		if hit, _ := ViolatesProtectedPaths(envCmd("bash", cmd), prefixes); !hit {
			t.Errorf("%q must be a protected-path hit", cmd)
		}
		if hitOnly {
			continue
		}
		quiet := strings.NewReplacer("{N}", other.native, "{S}", other.slash, "{M}", other.msys).Replace(sh)
		if hit, why := ViolatesProtectedPaths(envCmd("bash", quiet), prefixes); hit {
			t.Errorf("%q must not be a protected-path hit: %s", quiet, why)
		}
	}
	// TMPDIR in the native form, as Windows sets it.
	t.Setenv("TMPDIR", prot.native)
	cmd := `T=$(mktemp); echo x > "$T"`
	if hit, _ := ViolatesProtectedPaths(envCmd("bash", cmd), prefixes); !hit {
		t.Errorf("%q with TMPDIR=%s must be a protected-path hit", cmd, prot.native)
	}
	// A tar that keeps absolute member names can write on any drive.
	for _, c := range []string{`tar -xPf a.tar`, `tar --absolute-names -xf a.tar`} {
		if hit, _ := ViolatesProtectedPaths(envCmd("bash", c), prefixes); !hit {
			t.Errorf("%q must be a protected-path hit", c)
		}
	}
}

// TestWindowsPathFormsReachProtectedRead: a read of a protected directory
// is found in every Windows spelling, through a variable, a recursive read
// and a glob. Reads elsewhere stay allowed, except those marked "!": a
// variable word that ends in the name of a protected file fails closed on
// every system. A read of /dev/stdin stays allowed.
func TestWindowsPathFormsReachProtectedRead(t *testing.T) {
	prot, other := windowsFormDirs(t)
	prefixes := []string{prot.native}
	shapes := []string{
		`cat '{N}\settings.json'`,
		`cat {S}/settings.json`,
		`cat {M}/settings.json`,
		`!P={S}; cat "$P/settings.json"`,
		`!export P='{N}'; cat "$P\settings.json"`,
		`grep -R key '{N}'`,
		`grep -R key {S}`,
		`grep -r key {M}`,
		`cat {S}/set*`,
		`cat {M}/set*`,
	}
	for _, sh := range shapes {
		sh, hitOnly := strings.CutPrefix(sh, "!")
		cmd := strings.NewReplacer("{N}", prot.native, "{S}", prot.slash, "{M}", prot.msys).Replace(sh)
		if hit, _ := ViolatesProtectedReadPaths(envCmd("bash", cmd), prefixes); !hit {
			t.Errorf("%q must be a protected-path read hit", cmd)
		}
		if hitOnly {
			continue
		}
		quiet := strings.NewReplacer("{N}", other.native, "{S}", other.slash, "{M}", other.msys).Replace(sh)
		if hit, why := ViolatesProtectedReadPaths(envCmd("bash", quiet), prefixes); hit {
			t.Errorf("%q must not be a protected-path read hit: %s", quiet, why)
		}
	}
	for _, cmd := range []string{`cat /dev/stdin`, `head -n 1 /dev/stdin`} {
		if hit, why := ViolatesProtectedReadPaths(envCmd("bash", cmd), prefixes); hit {
			t.Errorf("%q must not be a protected-path read hit: %s", cmd, why)
		}
	}
}

// TestWindowsDriveRelativeWrites: C:x names x in the current directory of
// drive C, which is the working directory of the call when that is on C. A
// drive-relative write into a protected directory is a hit; one elsewhere
// stays allowed.
func TestWindowsDriveRelativeWrites(t *testing.T) {
	prot, _ := windowsFormDirs(t)
	pc := prot.native
	vol := filepath.VolumeName(pc)
	parent := filepath.Dir(pc)
	for _, c := range []struct {
		cwd, cmd string
		hit      bool
	}{
		{pc, "echo x > " + vol + "settings.json", true},
		{parent, "echo x > " + vol + ".claude/settings.json", true},
		{parent, "cd " + vol + ".claude && touch settings.json", true},
		{parent, "rm -rf " + vol + ".claude", true},
		{parent, "echo x > " + vol + "other.txt", false},
	} {
		env := reviewEnv(t, "Bash", "shell", c.cwd, map[string]interface{}{"command": c.cmd, "cwd": c.cwd})
		if hit, why := ViolatesProtectedPaths(env, []string{pc}); hit != c.hit {
			t.Errorf("%q in %s: hit %v (%s), want %v", c.cmd, c.cwd, hit, why, c.hit)
		}
	}
}
