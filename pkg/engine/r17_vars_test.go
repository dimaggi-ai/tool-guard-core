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
	// These tests set TMPDIR to a directory of their own, which the
	// mktemp of macOS does not use (TestMktempDarwinUserTemp).
	old := assignDarwinMktemp
	assignDarwinMktemp = false
	t.Cleanup(func() { assignDarwinMktemp = old })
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

// The mktemp of macOS makes a file with no directory given in the per-user
// directory (_CS_DARWIN_USER_TEMP_DIR), whatever TMPDIR says. Such a path is
// read only when TMPDIR is that directory. A directory given is read as on
// other systems.
func TestMktempDarwinUserTemp(t *testing.T) {
	root, _, prefixes := r17VarsEnv(t)
	assignDarwinMktemp = true // r17VarsEnv restores it
	own := root + "/tmp"
	user := "/var/folders/ab/cd0000gn/T"
	given := []string{"mktemp -p " + own, "mktemp -d -p " + own, "mktemp --tmpdir=" + own, "mktemp " + own + "/x.XXXXXX"}
	chosen := []string{"mktemp", "mktemp -d", "mktemp -u", "mktemp -t x", "mktemp --tmpdir x.XXXX"}
	for _, c := range []struct {
		tmpdir string
		read   string // the directory read for the chosen forms, or ""
	}{
		{user + "/", user},
		{user, user},
		{"/private" + user + "/", "/private" + user},
		{own, ""},
		{"/tmp", ""},
		{"-", ""}, // not set
		{"/var/folders/ab/T/", ""},
		{user + "/x", ""},
		{"/var/folders/a b/cd/T/", ""},
	} {
		if c.tmpdir == "-" {
			t.Setenv("TMPDIR", "")
			os.Unsetenv("TMPDIR")
		} else {
			t.Setenv("TMPDIR", c.tmpdir)
		}
		for _, inner := range chosen {
			v, ok := assignMktemp(inner, "tmp=$("+inner+")")
			if ok != (c.read != "") || ok && v.dir != c.read {
				t.Errorf("TMPDIR=%q %q: read=%v dir=%q, want %q", c.tmpdir, inner, ok, v.dir, c.read)
			}
		}
		for _, inner := range given {
			if v, ok := assignMktemp(inner, "tmp=$("+inner+")"); !ok || v.dir != own {
				t.Errorf("TMPDIR=%q %q: read=%v dir=%q, want %q", c.tmpdir, inner, ok, v.dir, own)
			}
		}
	}
	t.Setenv("TMPDIR", own)
	r17VarsCheck(t, prefixes, `tmp=$(mktemp); rm -f "$tmp"`, true)
	r17VarsCheck(t, prefixes, `tmp=$(mktemp -p `+own+`); rm -f "$tmp"`, false)
}

// r17LongForm returns the slash path p with each short 8.3 part replaced
// by its long name. Outside Windows it returns p.
func r17LongForm(p string) string {
	parts := strings.Split(p, "/")
	for i := 1; i < len(parts); i++ {
		if !strings.Contains(parts[i], "~") {
			continue
		}
		if long := netLongName(filepath.FromSlash(strings.Join(parts[:i+1], "/"))); long != "" {
			parts[i] = long
		}
	}
	return strings.Join(parts, "/")
}

// With TMPDIR not set, Git Bash and MSYS2 make the file in /tmp, which they
// mount on the temp directory of the Windows user (%TEMP%), not in a /tmp
// of the drive. The engine read /tmp.
// r17MsysForm returns the Git Bash form /c/x of the path C:/x, or "".
func r17MsysForm(p string) string {
	if len(p) < 3 || p[1] != ':' || p[2] != '/' {
		return ""
	}
	return "/" + strings.ToLower(p[:1]) + p[2:]
}

func TestMktempWindowsNoTMPDIR(t *testing.T) {
	r17VarsEnv(t)
	t.Setenv("TMPDIR", "")
	os.Unsetenv("TMPDIR")
	old, oldTemp := netWindows, assignUserTemp
	t.Cleanup(func() { netWindows, assignUserTemp = old, oldTemp })
	// On Windows the real one, on GitHub's runners with a short name;
	// elsewhere a directory that is not /tmp (a drive path is not absolute
	// there), so the test tells the two readings apart.
	if runtime.GOOS != "windows" {
		assignUserTemp = func() string { return "/users/RUNNER~1/AppData/Local/Temp" }
	}
	for _, win := range []bool{true, false} {
		netWindows = win
		want := "/tmp"
		if win {
			want = strings.ReplaceAll(assignUserTemp(), `\`, "/")
		}
		for _, inner := range []string{"mktemp", "mktemp -d", "mktemp -u", "mktemp -t x.XXXX", "mktemp --tmpdir x.XXXX"} {
			if v, ok := assignMktemp(inner, "tmp=$("+inner+")"); !ok || v.dir != want {
				t.Errorf("windows=%v %q: read=%v dir=%q, want %q", win, inner, ok, v.dir, want)
			}
		}
	}
	t.Logf("temp directory %s", assignUserTemp())
}

// A tilde inside a directory name of mktemp is part of the name, as in the
// Windows short name RUNNER~1 that GitHub's Windows runners have in TMP.
// The value was left unread, so every later use of the name was denied.
// A tilde after = or : is expanded by zsh (MAGIC_EQUAL_SUBST) and stays
// unread; one at the start of a word is the home directory.
func TestMktempTildeInsideName(t *testing.T) {
	root, home, prefixes := r17VarsEnv(t)
	short := root + "/RUNNER~1/Temp"
	if err := os.MkdirAll(filepath.FromSlash(short), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", short)
	cases := []struct {
		cmd  string
		deny bool
	}{
		{`tmp=$(mktemp); rm -f "$tmp"`, false},
		{`d=$(mktemp -d) && rm -rf "$d/x"`, false},
		{`tmp=$(mktemp -p ` + short + `); echo x > "$tmp"`, false},
		{`tmp=$(mktemp -p` + short + `); echo x > "$tmp"`, false},
		{`tmp=$(mktemp --tmpdir=` + short + ` x.XXXX); echo x > "$tmp"`, false},
		{`tmp=$(mktemp ` + short + `/r17.XXXXXX); rm -f "$tmp"`, false},
		// Twins: the protected path, or a tilde the shell can expand.
		{`tmp=$(mktemp -p ~/.claude); rm -f "$tmp"`, true},
		{`tmp=$(mktemp --tmpdir=~/.claude); rm -f "$tmp"`, true},
		{`tmp=$(mktemp --tmpdir=` + short + `:~/.claude); rm -f "$tmp"`, true},
		{`tmp=$(mktemp -p ` + short + `/a=~/.claude); rm -f "$tmp"`, true},
		{`tmp=$(mktemp ` + home + `/.claude/x~.XXXXXX); rm -f "$tmp"`, true},
		{`tmp=$(mktemp -p ` + short + ` x~y.XXXX); rm -f "$tmp"`, true},
		// -p~/x is ~/x under the working directory, here the protected
		// one; it was read as the home directory.
		{`cd ` + home + `/.claude && tmp=$(mktemp -p~/x); echo x > "$tmp"`, true},
		// The protected directory named in full.
		{`tmp=$(mktemp -p ` + home + `/.claude); echo x > "$tmp"`, true},
		{`tmp=$(mktemp ` + home + `/.claude/x.XXXXXX); rm -f "$tmp"`, true},
	}
	// On Windows the protected directory has a short 8.3 name too. Now
	// that a tilde in a directory is read, the path of $(mktemp) in that
	// directory must still be protected.
	for s, long := range netShortNames(filepath.FromSlash(home)) {
		if long != ".claude" {
			continue
		}
		dirs := []string{home + "/" + s, home + "/" + strings.ToLower(s)}
		// Git Bash names drive C: as /c.
		if m := r17MsysForm(home); m != "" {
			dirs = append(dirs, m+"/"+s, m+"/.claude")
		}
		for _, sd := range dirs {
			cases = append(cases, []struct {
				cmd  string
				deny bool
			}{
				{`tmp=$(mktemp -p ` + sd + `); echo x > "$tmp"`, true},
				{`tmp=$(mktemp --tmpdir=` + sd + `); rm -f "$tmp"`, true},
				{`tmp=$(mktemp ` + sd + `/x.XXXXXX); rm -f "$tmp"`, true},
			}...)
		}
		t.Logf("short name rows for %s", s)
	}
	// The other way: the protected directory is written with a short name
	// above it (a TMP of C:/Users/RUNNER~1/...), the mktemp directory with
	// the long one.
	if lh := r17LongForm(home); lh != home {
		cases = append(cases, []struct {
			cmd  string
			deny bool
		}{
			{`tmp=$(mktemp -p ` + lh + `/.claude); echo x > "$tmp"`, true},
			{`tmp=$(mktemp ` + lh + `/.claude/x.XXXXXX); rm -f "$tmp"`, true},
			{`tmp=$(mktemp -p ` + r17LongForm(root) + `/tmp); echo x > "$tmp"`, false},
		}...)
		t.Logf("long name rows for %s", lh)
	}
	for _, c := range cases {
		r17VarsCheck(t, prefixes, c.cmd, c.deny)
	}
	// The value itself, apart from the words of the command that name the
	// protected path: under zsh's MAGIC_EQUAL_SUBST, C:~ is drive C: and
	// the home directory.
	for _, inner := range []string{
		"mktemp --tmpdir=" + short + ":~",
		"mktemp --tmpdir=C:~",
		"mktemp -p " + short + "/a:~",
		"mktemp -p " + short + "/a=~",
		"mktemp " + short + "/a=~/x.XXXX",
		// -p~/x is the directory ~/x under the working directory: the
		// tilde is inside the word, and no shell expands it.
		"mktemp -p~/x",
		"mktemp -dp~",
		"mktemp -p~/RUNNER~1",
	} {
		if v, ok := assignMktemp(inner, inner); ok {
			t.Errorf("%q: read as %q, want unread", inner, v.text)
		}
	}
	for _, inner := range []string{"mktemp -p " + short, "mktemp -d --tmpdir=" + short, "mktemp " + short + "/x.XXXX"} {
		if v, ok := assignMktemp(inner, inner); !ok || v.dir != short {
			t.Errorf("%q: read as %q (dir %q, ok %v), want dir %q", inner, v.text, v.dir, ok, short)
		}
	}
	// TMPDIR is not expanded by the shell: a leading tilde there is a
	// relative directory, not the home.
	t.Setenv("TMPDIR", "~/.claude")
	r17VarsCheck(t, prefixes, `tmp=$(mktemp); rm -f "$tmp"`, true)
	t.Setenv("TMPDIR", "~")
	r17VarsCheck(t, prefixes, `tmp=$(mktemp -d); rm -rf "$tmp/x"`, true)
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
