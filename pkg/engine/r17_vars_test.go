package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// r17VarsEnv makes a home with a protected ~/.claude and a TMPDIR beside it,
// not above it: the test directory is under /tmp, and a TMPDIR above a
// protected path leaves every mktemp value unread.
func r17VarsEnv(t *testing.T) (root, home string, prefixes []string) {
	t.Helper()
	root = filepath.ToSlash(t.TempDir())
	home = root + "/home"
	for _, d := range []string{home + "/.claude", root + "/tmp", root + "/pid"} {
		if err := os.MkdirAll(filepath.FromSlash(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", root+"/tmp")
	for _, name := range []string{"f", "d", "x", "tmp", "out", "a", "b"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	return root, home, []string{home + "/.claude"}
}

func r17VarsCheck(t *testing.T, prefixes []string, cmd string, deny bool) {
	t.Helper()
	params, _ := json.Marshal(map[string]string{"command": cmd})
	env := &domain.ActionEnvelope{ToolName: "Bash", ToolGroup: "shell", Parameters: params}
	if hit, reason := ViolatesProtectedPaths(env, prefixes); hit != deny {
		t.Errorf("%q: deny=%v, want %v (%s)", cmd, hit, deny, reason)
	}
}

// A name the same command sets to text it holds is read as that text: a
// literal, a literal with $$ or $RANDOM in its last part, or the new path
// of $(mktemp ...). A trap action reads the value the name has at exit.
// Twin rows: the same form with a protected value still denies.
func TestR17VarsResolveAssignedNames(t *testing.T) {
	root, home, prefixes := r17VarsEnv(t)
	cases := []struct {
		cmd  string
		deny bool
	}{
		// The reported false denies.
		{`f=out.txt; rm -f "$f"`, false},
		{`tmp=$(mktemp); rm -f "$tmp"`, false},
		{`tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT`, false},
		{`tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT; echo x > "$tmp"`, false},
		{`tmp=/tmp/x.$$; trap 'rm -f "$tmp"' EXIT`, false},
		{`d=build; rm -rf "$d"`, false},
		{`out=$(mktemp -d) && cp a "$out/" && rm -rf "$out"`, false},
		// Their twins: the value names the protected path.
		{`d=$HOME/.claude; rm -rf "$d"`, true},
		{`f=~/.claude/settings.json; trap 'rm -f "$f"' EXIT`, true},
		{`tmp=$(mktemp -p ~/.claude); rm -f "$tmp"`, true},
		{`TMPDIR=~/.claude; tmp=$(mktemp); rm "$tmp"`, true},
		{`x=out.txt; x=~/.claude/settings.json; rm "$x"`, true},
		{`f=a; if c; then f=~/.claude/settings.json; fi; rm "$f"`, true},
		{`f=` + home + `/.claude/settings.json; rm -f "$f"`, true},
		{`f=` + home + `/.claude/settings.json; trap 'rm -f "$f"' EXIT`, true},

		// Values the guard cannot know keep their verdict.
		{`rm -f "$tmp"`, true},
		{`rm -f "$1"`, true},
		{`trap 'rm -f "$tmp"' EXIT`, true},
		{`tmp=$(cat f); rm -f "$tmp"`, true},
		{`tmp=$(mktemp; rm -rf ~); rm -f "$tmp"`, true},

		// A trap set before the assignment reads the value at exit, and
		// nothing when the shell exits before the assignment.
		{`trap 'rm -rf "$d"' EXIT; d=$(mktemp -d)`, false},
		{`trap 'rm -f "$f"' EXIT; f=out.txt; touch "$f"`, false},
		{`trap 'rm -f "$f"' EXIT; f=` + home + `/.claude/settings.json`, true},
		{`trap 'rm -rf "$d"' EXIT; d=~/.claude`, true},
		// mktemp can fail and print nothing: "$b$a" is then the protected
		// path.
		{`a=` + home + `/.claude; b=$(mktemp -d); rm -rf "$b$a"`, true},
		{`d=$(mktemp -d); rm -rf "$d"/*`, true},
		{`d=$(mktemp -d) && rm -rf "$d/x"`, false},

		// mktemp forms (GNU and BSD agree on the directory).
		{`tmp=$(mktemp -d -t r17.XXXXXX); rm -rf "$tmp"`, false},
		{`tmp=$(mktemp --tmpdir r17.XXXXXX); rm -f "$tmp"`, false},
		{`tmp=$(mktemp -p ` + root + `/tmp r17.XXXXXX); rm -f "$tmp"`, false},
		{`tmp="$(mktemp -dq --suffix=.d)"; rm -rf "$tmp"`, false},
		{`tmp=$(mktemp ` + root + `/tmp/r17.XXXXXX); rm -f "$tmp"`, false},
		// The directory is the protected path, inside it, or above it.
		{`tmp=$(mktemp -p ~); rm -rf "$tmp"`, true},
		{`tmp=$(mktemp -d -p ` + home + `); rm -rf "$tmp"`, true},
		{`tmp=$(mktemp --tmpdir=` + home + `/.claude); rm -f "$tmp"`, true},
		{`tmp=$(mktemp ` + home + `/.cXXXXXX); rm -rf "$tmp"`, true},
		{`tmp=$(mktemp ~/.claude/x.XXXXXX); rm -f "$tmp"`, true},
		// Forms whose directory is not known.
		{`tmp=$(mktemp -t x -p ` + root + `/tmp); rm -f "$tmp"`, true},
		{`tmp=$(mktemp r17.XXXXXX); rm -f "$tmp"`, true},
		{`tmp=$(mktemp --tmpdir=~/x); rm -f "$tmp"`, true},
		{`tmp=$(mktemp a b); rm -f "$tmp"`, true},
		{`tmp=$(mktemp -x); rm -f "$tmp"`, true},
		{`tmp=$(mktemp -d); echo > ~/.c"$tmp"`, true},

		// A $$ value whose last part can be the protected name.
		{`f=` + home + `/.claude$$; rm -rf "$f"`, true},
		{`f=` + home + `/x.$$; rm -rf "$f"`, false},
		{`f=` + home + `/$$/x; rm -rf "$f"`, true},
		{`f=x.$$; rm -rf "$f"`, true},

		// A command that can assign the name out of sight. read -rad,
		// read -raf, wait -pf and printf -vf assign the attached name.
		{`d=build; read -rad < x; rm -rf "$d"`, true},
		{`f=out.txt; read -raf < list.txt; rm -rf "$f"`, true},
		{`f=out.txt; wait -pf; rm -rf "$f"`, true},
		{`f=out.txt; printf -vf %s ~/.claude; rm -rf "$f"`, true},
		{`f=out.txt; read f; rm -rf "$f"`, true},
		{`f=out.txt; trap 'read f' EXIT; rm -rf "$f"`, true},
		{`f=out.txt; [[ 1 -eq f=2 ]]; rm -rf "$f"`, true},
		{`f=out.txt; rm *(e:'f=~/.claude':) "$f"`, true},
		{`f=out.txt; bash -c 'rm -rf "$f"'`, true},
		// A program outside the shell cannot assign it: -f is a flag.
		{`f=out.txt; [[ -f "$f" ]] && rm -f "$f"`, false},
		{`f=out.txt; cp -f a "$f" && ls -f f`, false},
	}
	for _, c := range cases {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
}

// A $$ value names a file that exists before the command runs. A symbolic
// link there with a name the value can take may point anywhere.
func TestR17VarsPidValueSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	root, home, prefixes := r17VarsEnv(t)
	cmd := `f=` + root + `/pid/x.$$; echo x > "$f"`
	r17VarsCheck(t, prefixes, cmd, false)
	if err := os.Symlink(home+"/.claude/settings.json", filepath.FromSlash(root+"/pid/x.4242")); err != nil {
		t.Fatal(err)
	}
	r17VarsCheck(t, prefixes, cmd, true)
}

// The guard reads the same values: a name an option assigns is not read.
func TestR17VarsGuard(t *testing.T) {
	r17VarsEnv(t)
	for _, c := range []struct{ cmd, want string }{
		{`f=out.txt; rm -f "$f"`, "allow"},
		{`d=/; rm -rf "$d"`, "deny"},
		{`d=build; read -rad < x; rm -rf "$d"`, "ask"},
		{`d=build; trap 'rm -rf "$d"' EXIT`, "allow"},
		{`d=/; trap 'rm -rf "$d"' EXIT`, "deny"},
	} {
		got, why := ClassifyGuardCommand(c.cmd, "")
		if got != c.want && !(c.want == "ask" && got == "deny") {
			t.Errorf("%q: %s (%s), want %s", c.cmd, got, why, c.want)
		}
		if c.want == "allow" && strings.TrimSpace(why) != "" {
			t.Errorf("%q: allow with reason %q", c.cmd, why)
		}
	}
}
