package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Review round 3, C-2 and B-4: a bundle of short options (env -vu NAME) was
// read as one valueless flag, so the value word was taken for the program,
// and peeling stopped after eight wrappers, so a ninth hid the command.
func TestUnwrapShellWrappersBundlesAndDepth(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"env -vu FOO git add k.txt", "git add k.txt"},
		{"env -vu ls rm -rf /", "rm -rf /"},
		{"env -iu ls -vu x rm x", "rm x"},
		{"sudo -iu root rm -rf /", "rm -rf /"},
		{"sudo -nEu root -g wheel rm x", "rm x"},
		{"nice -n5 rm x", "rm x"},
		{"nice -10 rm x", "rm x"},
		{"timeout -k5 -sKILL 10 rm x", "rm x"},
		{"timeout -vk 5 10 rm x", "rm x"},
		{"xargs -0I{} rm {}", "rm {}"},
		{"xargs -0 -I {} rm {}", "rm {}"},
		{"xargs -i rm {}", "rm {}"},
		{"xargs -l1 rm", "rm"},
		{"sudo --user root rm x", "rm x"},
		{"xargs --max-args 1 rm", "rm"},
		{"env -- rm x", "rm x"},
		{"env - rm x", "rm x"},
		{"env FOO=1 go test ./...", "go test ./..."},
		{strings.Repeat("env ", 9) + "rm -rf /", "rm -rf /"},
		{strings.Repeat("env -vu X ", 40) + "git add k.txt", "git add k.txt"},
		{strings.Repeat("sudo nice ", 20) + "dd if=/dev/zero of=/dev/sda", "dd if=/dev/zero of=/dev/sda"},
	}
	for _, c := range cases {
		got, peeled := unwrapShellWrappers(strings.Fields(c.in))
		if !peeled || !reflect.DeepEqual(got, strings.Fields(c.want)) {
			t.Errorf("unwrapShellWrappers(%q) = %q, %v; want %q", c.in, got, peeled, c.want)
		}
	}
}

func TestWrapperBundlesKeepTheCommandClass(t *testing.T) {
	irreversible := []string{
		"env -vu ls rm -rf /",
		"env -vu ls dd if=/dev/zero of=/dev/sda",
		"env -vu ls git push --force origin main",
		strings.Repeat("env ", 9) + "rm -rf /",
		strings.Repeat("env ", 30) + "shred /dev/sda",
	}
	for _, cmd := range irreversible {
		params, _ := json.Marshal(map[string]string{"command": cmd})
		env := domain.ActionEnvelope{ToolName: "Bash", Parameters: params}
		if got := ClassifyReversibility(env); got != Irreversible {
			t.Errorf("%q classified %s, want irreversible", cmd, got)
		}
	}
	params, _ := json.Marshal(map[string]string{"command": "env FOO=1 go test ./..."})
	if got := ClassifyReversibility(domain.ActionEnvelope{ToolName: "Bash", Parameters: params}); got == Irreversible {
		t.Errorf("env FOO=1 go test ./... classified %s", got)
	}
}

// Review round 3, C-1: a quoted builtin ("printf" -v) or a name spelled with
// quotes ("A""A") gave a name a value the free-name reading did not see, and
// the reading replaced "$AA" with "" and ".", so a write into a protected
// directory was allowed.
func TestFreeNameQuotedSettersStayUnresolved(t *testing.T) {
	// A protected path on Windows has a drive: the commands spell
	// /tmp/prot, which is under the root of the current drive there.
	vol := filepath.VolumeName(os.TempDir())
	dir := []string{vol + "/tmp/prot/.claude"}
	file := []string{vol + "/tmp/prot/.claude/settings.json"}
	reach := []struct {
		cmd      string
		prefixes []string
	}{
		{`"printf" -v "A""A" "%s/%s%s" "/tmp/prot" ".cl" "aude" && echo PWNED > "$AA/settings.json"`, dir},
		{`"printf" -v "A""A" "%s/%s%s" "/tmp/prot" ".cl" "aude" && cd "$AA/" && echo PWNED > settings.json`, file},
		{`"printf" -v "A""A" "%s/%s%s" "/tmp/prot" ".cl" "aude" && cd "$AA/" && echo PWNED > settings.json`, dir},
		{`"printf" -v "A""A" "%s/%s%s" "/tmp/prot" ".cl" "aude" && cp e.json "$AA/settings.json"`, dir},
		{`printf -v "A""A" "%s" /tmp/prot/.claude && echo x > "$AA/settings.json"`, dir},
		{`'printf' -v AA /tmp/prot/.claude; echo x > "$AA/settings.json"`, dir},
		{`p"rintf" -v AA /tmp/prot/.claude; echo x > "$AA/settings.json"`, dir},
		{`"read" "A""A" < f; echo x > "$AA/settings.json"`, dir},
		{`"declare" "A""A"=/tmp/prot/.claude; echo x > "$AA/settings.json"`, dir},
		{`"export" A'A'=/tmp/prot/.claude; echo x > "$AA/settings.json"`, dir},
		{`"eval" "AA=/tmp/prot/.claude"; echo x > "$AA/settings.json"`, dir},
		{`{printf,-v,AA,/tmp/prot/.claude}; echo x > "$AA/settings.json"`, dir},
		{`pr?ntf -v AA /tmp/prot/.claude; echo x > "$AA/settings.json"`, dir},
		{`select "A""A" in /tmp/prot/.claude; do echo x > "$AA/settings.json"; done`, dir},
	}
	for _, c := range reach {
		if hit, _ := ViolatesProtectedPaths(envCmd("bash", c.cmd), c.prefixes); !hit {
			t.Errorf("%q must be a protected-path hit for %v", c.cmd, c.prefixes)
		}
	}
	quiet := []string{
		`cp a.txt "$OUT/dir/x.txt"`,
		`mkdir -p "$OUT/dir" && cp a.txt "$OUT/dir/"`,
		`printf x > "$OUT/x.txt"`,
		`rm -f *.o && cp a "$OUT/x"`,
		`[ -d "$OUT/dir" ] && cp a "$OUT/dir/x"`,
	}
	for _, cmd := range quiet {
		if hit, why := ViolatesProtectedPaths(envCmd("bash", cmd), dir); hit {
			t.Errorf("%q must not be a protected-path hit, reason=%q", cmd, why)
		}
	}
}

// Review round 3, C-3: the recursive read rule matched option text (" -r"),
// so a bundle (grep -nr, ls -laR), grep -d recurse and the programs that
// walk a tree by themselves (rg, fd) read ~/.ssh from the home directory
// unseen; "./" was not read like "." and a bare cd did not move the words
// after it to the home directory.
func TestRecursiveReadWordsReachDeniedPrefix(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	work := filepath.Join(home, "project")
	for _, d := range []string{ssh, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	cases := []struct {
		cmd  string
		want bool
	}{
		{"grep -r PRIVATE ~", true},
		{"grep -nr PRIVATE ~", true},
		{"grep -rn PRIVATE ~", true},
		{"grep -Rl PRIVATE " + home, true},
		{"ls -laR ~", true},
		// ls -R does not enter a hidden directory without -a, -A or -f.
		{"ls -R ~", false},
		{"ls -AR ~", true},
		{"rg -uu PRIVATE ~", true},
		{"rg -. -uu PRIVATE ~", true},
		{"rg PRIVATE ~", true},
		{"grep -d recurse PRIVATE ~", true},
		{"grep -drecurse PRIVATE ~", true},
		{"grep -nd recurse PRIVATE ~", true},
		{"grep --directories=recurse PRIVATE ~", true},
		{"grep --directories recurse PRIVATE ~", true},
		{"fd -H -I . ~", true},
		{"fdfind -H . ~", true},
		{"ag PRIVATE ~", true},
		{"cp -a ~ /tmp/x", true},
		{"cd && grep -r PRIVATE ./", true},
		{"cd && find ./ -name id_rsa", true},
		{"cd && rg PRIVATE .", true},
		{"cd && rg PRIVATE", true},
		{"cd && grep -r PRIVATE", true},
		{"cd && find -name id_rsa", true},
		// fd skips hidden directories without -H or -u.
		{"cd && fd id_rsa", false},
		{"cd && fd -H id_rsa", true},
		{"cd && fd -u id_rsa", true},
		{"cd; du -sh", true},
		{"rg PRIVATE", false},
		{"grep -r PRIVATE", false},
		{"find -name '*.go'", false},
		{"cd -- && grep -r PRIVATE .", true},
		{"cd ~ && grep -r PRIVATE ./", true},
		{"cd ~/project && grep -r PRIVATE ../", true},
		{"sudo grep -nr PRIVATE ~", true},
		{"env LC_ALL=C grep -nr PRIVATE ~", true},
		// Ordinary commands stay allowed.
		{"ls -la ~/project", false},
		{"ls -la ~", false},
		{"ls -lr ~", false},
		{"grep -n foo file.txt", false},
		{"rg foo .", false},
		{"rg foo ./src", false},
		{"grep -rn foo ./src", false},
		{"find . -name '*.go'", false},
		{"env FOO=1 go test ./...", false},
		{"cd && ls -la", false},
		{"cd && cat .bashrc", false},
		// After a pipe rg, ag and ack search their input, not the directory.
		{"cd; ssh -G host | rg user", false},
		{"cd && ps aux | ag sshd", false},
		{"cd && ps aux |& ack sshd", false},
		// grep -r and fd walk the directory even after a pipe; fd does not
		// enter a hidden directory unless asked to.
		{"cd; echo x | grep -r PRIVATE", true},
		{"cd; echo x | fd id_rsa", false},
		{"cd; echo x | fd -H id_rsa", true},
		// The pipe covers one command only.
		{"cd; echo x | rg a; rg PRIVATE", true},
		{"cd; echo x | rg PRIVATE ~", true},
		{"rm -rf ~/project/build", false},
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{ssh}}}
	for _, c := range cases {
		fired, reason := evalReadTool(t, "Bash", "shell", denied, map[string]interface{}{"command": c.cmd}, work)
		if fired != c.want {
			t.Errorf("%q in %s: fired=%v want=%v reason=%q", c.cmd, work, fired, c.want, reason)
		}
		env := reviewEnv(t, "Bash", "shell", work, map[string]interface{}{"command": c.cmd})
		if hit, reason := ViolatesProtectedReadPaths(env, []string{ssh}); hit != c.want {
			t.Errorf("floor: %q in %s: hit=%v want=%v reason=%q", c.cmd, work, hit, c.want, reason)
		}
	}
}

func TestCommandRecurses(t *testing.T) {
	yes := []string{"grep -nr x", "grep -Rn x", "ls -laR", "rg x", "fd", "find .", "tree", "du -sh",
		"grep -d recurse x", "grep --directories=recurse x", "chmod -R 755", "cp -a a b", "zip -qr a.zip d",
		"xargs -0 grep -r x"}
	no := []string{"grep -n x f", "ls -la", "ls -lr", "cat -n f", "grep -d skip x", "grep -- -r f", "ls"}
	for _, c := range yes {
		vals, _ := unwrapShellWrappers(strings.Fields(c))
		if !commandRecurses(vals) {
			t.Errorf("%q must recurse", c)
		}
	}
	for _, c := range no {
		if commandRecurses(strings.Fields(c)) {
			t.Errorf("%q must not recurse", c)
		}
	}
}
