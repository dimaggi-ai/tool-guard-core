package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// A word built from a name the command never assigns ("$D/x", "$OUT/dir/x")
// is not a protected-path hit unless it can reach a protected path: the name
// is assigned a protected path in the same command, the fixed part of the
// word already names one, or the name holds one in this environment.
func TestProtectedPathsFreeNames(t *testing.T) {
	root := t.TempDir()
	guarded := filepath.Join(root, "guard")
	if err := os.MkdirAll(filepath.Join(guarded, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	// KNOWN (Windows): freeNameSafeValue does not accept a backslash in an
	// environment value, so a native Windows value fails closed (a false
	// positive, not a gap). The case below tests the forward-slash form.
	t.Setenv("TG_FREE_SAFE", filepath.ToSlash(filepath.Join(root, "scratch")))
	t.Setenv("TG_FREE_GUARD", guarded)
	t.Setenv("TG_FREE_ODD", "a b")
	// The names the cases use are free: unset them for this test.
	for _, name := range []string{"D", "OUT", "X", "P", "CMD", "S", "OLD", "NEW"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	prefixes := []string{guarded, filepath.Join(home, ".claude")}

	cases := []struct {
		name, cmd, cwd string
		deny           bool
	}{
		// The reported false positives: the name is never assigned.
		{"rm into a free directory", `rm -rf "$D/x"`, "", false},
		{"cp into a free directory", `cp a.txt "$OUT/dir/x.txt"`, "", false},
		{"redirect into a free directory", `go build ./... > "$OUT/build.log"`, "", false},
		{"braced free name", `cp a ${OUT}/a`, "", false},
		{"quote before the slash", `rm -rf "$D"/x`, "", false},
		{"free name set in the environment", `cp a "$TG_FREE_SAFE/x"`, "", false},
		{"HOME outside the protected path", `rm -rf "$HOME/x"`, "", false},

		// It can reach a protected path.
		{"literal assignment of the protected path", "D=" + guarded + "; rm -rf \"$D/x\"", "", true},
		{"literal assignment above the protected path", "D=" + root + "; rm -rf $D/guard", "", true},
		{"fixed part names the protected path", `rm -rf "$D` + guarded + `/x"`, "", true},
		{"fixed part ends like the protected path", `rm -rf "$X/guard/policy.yaml"`, "", true},
		{"fixed part is a pattern of the protected path", `rm -rf "$X"/gu*/policy.yaml`, "", true},
		{"HOME names the protected path", `cp a "$HOME/.claude/settings.json"`, "", true},
		{"environment value is the protected path", `rm -rf "$TG_FREE_GUARD/x"`, "", true},
		{"environment value cannot be read", `rm -rf "$TG_FREE_ODD/x"`, "", true},
		{"working directory inside the protected path", `rm -rf "$D/x"`, filepath.Join(guarded, "sub"), true},

		// Uses that stay unresolved fail closed as before.
		{"assigned after a command", "true; D=/tmp; rm -rf $D/x", "", true},
		{"assigned from a substitution", "D=$(pwd); rm -rf \"$D/x\"", "", true},
		{"read into the name", "read D; rm -rf \"$D/x\"", "", true},
		// A loop name is not free: forLoopReadings reads it as each word
		// of the list (F38), so a list that holds the protected path denies.
		{"loop variable", "for D in a " + guarded + "; do rm -rf \"$D/x\"; done", "", true},
		{"loop variable from a substitution", "for D in $(ls); do rm -rf \"$D/x\"; done", "", true},
		{"unset first", "unset D; rm -rf \"$D/x\"", "", true},
		{"default value", `rm -rf "${D:-/tmp}/x"`, "", true},
		{"positional parameter", `rm -rf "$1/x"`, "", true},
		{"name a shell sets", `rm -rf "$PWD/x"`, "", true},
		{"whole command text", `bash -c "$CMD" && rm -rf "$D/x"`, "", true},
		{"name as the program", `$P/rm -rf ` + guarded, "", true},
		{"printf -v can set it", `printf -v D %s x; rm -rf "$D/x"`, "", true},
		{"eval can set it", `eval "$S"; rm -rf "$D/x"`, "", true},
		{"use in single quotes", `bash -c 'rm -rf $D/x'`, "", true},
		{"use inside a sed script", `sed -i "s/$OLD/$NEW/" FILE`, "", true},
		{"use inside an option value", `cp a --target-directory=$D/x`, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := map[string]string{"command": c.cmd}
			if c.cwd != "" {
				p["cwd"] = c.cwd
			}
			params, _ := json.Marshal(p)
			env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
			hit, reason := ViolatesProtectedPaths(env, prefixes)
			if hit != c.deny {
				t.Errorf("%q: deny=%v, want %v (%s)", c.cmd, hit, c.deny, reason)
			}
		})
	}
}

// freeNameReadings reads each free name as nothing, as "." and as its value
// in the environment, and leaves every other expansion as written.
func TestFreeNameReadings(t *testing.T) {
	lookup := func(name string) (string, bool) {
		if name == "OUT" {
			return "/srv/out", true
		}
		return "", false
	}
	texts, ok := freeNameReadingsEnv(`cp "$1" "$OUT/x" $D/y`, []string{"/protected"}, lookup)
	if !ok {
		t.Fatal("want a reading")
	}
	want := []string{`cp "$1" "/x" ""/y`, `cp "$1" "./x" ./y`, `cp "$1" "/srv/out/x" ""/y`}
	if len(texts) != len(want) {
		t.Fatalf("readings = %q, want %q", texts, want)
	}
	for i := range want {
		if texts[i] != want[i] {
			t.Errorf("reading %d = %q, want %q", i, texts[i], want[i])
		}
	}
	for _, cmd := range []string{
		`echo "$D"`,                 // not a directory part
		`D=x; rm "$D/y"`,            // assigned: leadingAssignReadings reads it
		"rm `pwd`/$D/x",             // backquote
		`rm "$D/x" # note`,          // comment
		`rm "$D/x" <<EOF` + "\nEOF", // here-document
	} {
		if texts, ok := freeNameReadingsEnv(cmd, []string{"/protected"}, lookup); ok {
			t.Errorf("%q: got readings %q, want none", cmd, texts)
		}
	}
}
