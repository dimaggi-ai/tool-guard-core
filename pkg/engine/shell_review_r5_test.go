package engine

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Review round 5, B-03 and B-12: wrappers whose options or operands the
// reduction did not read (timeout +5, sudo VAR=val, env -- VAR=val, env -a,
// time -o, proxychains4 -f, busybox, parallel) and zsh =cmd left the
// wrapper or the option value in front, so it was taken for the program.
func TestUnwrapCommandRunnersR5(t *testing.T) {
	cases := []struct{ in, want string }{
		{"timeout +5 rg x ~", "rg x ~"},
		{"timeout 1e1 rg x ~", "rg x ~"},
		{"timeout 0x10 rm -rf /", "rm -rf /"},
		{"timeout 2.5e1s rm x", "rm x"},
		{"timeout inf rm x", "rm x"},
		{"sudo FOO=1 dd if=/dev/zero of=/dev/sda", "dd if=/dev/zero of=/dev/sda"},
		{"sudo -u root A=1 B=2 git add b.txt", "git add b.txt"},
		{"env -- FOO=1 dd of=/dev/sda", "dd of=/dev/sda"},
		{"env -i -- A=1 B=2 git add b.txt", "git add b.txt"},
		{"env -a fake git add b.txt", "git add b.txt"},
		{"env --argv0 fake rm x", "rm x"},
		{"/usr/bin/time -o /tmp/t mv a b", "mv a b"},
		{"time -f %e -o /tmp/t rg x ~", "rg x ~"},
		{"proxychains4 -f /tmp/p git add b.txt", "git add b.txt"},
		{"proxychains -q -f /tmp/p rm x", "rm x"},
		{"busybox dd if=/dev/zero of=/dev/sda", "dd if=/dev/zero of=/dev/sda"},
		{"toybox rm -rf /", "rm -rf /"},
		{"sudo busybox rm -rf /", "rm -rf /"},
		{"parallel rg PRIVATE ::: ~", "rg PRIVATE ::: ~"},
		{"parallel -j 4 rm -rf ::: /", "rm -rf ::: /"},
		{"parallel --jobs 2 -k git add", "git add"},
		{"=sudo =rm -rf /", "rm -rf /"},
		{"nohup =git push", "git push"},
	}
	for _, c := range cases {
		got, peeled := unwrapCommandRunners(strings.Fields(c.in))
		if !peeled || !reflect.DeepEqual(got, strings.Fields(c.want)) {
			t.Errorf("unwrapCommandRunners(%q) = %q, %v; want %q", c.in, got, peeled, c.want)
		}
	}
	if got, _ := unwrapCommandRunners(strings.Fields("=rm -rf /")); !reflect.DeepEqual(got, strings.Fields("rm -rf /")) {
		t.Errorf("unwrapCommandRunners(=rm -rf /) = %q; want rm -rf /", got)
	}
	// Not a wrapper run: the words stay.
	for _, in := range []string{"busybox --list", "parallel ::: a b", "git status", "ls =", "rm -- =x"} {
		got, _ := unwrapCommandRunners(strings.Fields(in))
		if !reflect.DeepEqual(got, strings.Fields(in)) {
			t.Errorf("unwrapCommandRunners(%q) = %q; want the words unchanged", in, got)
		}
	}
}

// B-02, B-11, B-12: a quoted assignment value (FOO="1" cmd), a function
// definition header, reserved words and zsh =cmd before the program.
func TestStripCommandPrefixR5(t *testing.T) {
	cases := []struct{ in, want string }{
		{`FOO="1" rm -rf x`, "rm"},
		{`FOO='1' mv a b`, "mv"},
		{`FOO="$HOME" BAR=$(pwd) chmod -R 777 x`, "chmod"},
		{`A="x y" sudo B='2' git add b.txt`, "git"},
		{"function f { rg PRIVATE ~", "rg"},
		{"function { rm -rf x", "rm"},
		{"{ dd if=/dev/zero of=/dev/sda", "dd"},
		{"! git push --force", "git"},
		{"then mkfs.ext4 /dev/sda", "mkfs.ext4"},
		{"do rm -rf x", "rm"},
		{"else rm -rf x", "rm"},
		{"=rm -rf /", "rm"},
		{"sudo =rm -rf /", "rm"},
		{"busybox dd of=/dev/sda", "dd"},
		{"parallel rg x ::: ~", "rg"},
	}
	for _, c := range cases {
		got := stripCommandPrefix(commandWords(tokenizeShell(c.in)))
		if len(got) == 0 || got[0].value != c.want {
			t.Errorf("stripCommandPrefix(%q) starts %v; want %q", c.in, got, c.want)
		}
	}
	// A quoted or expansion-built name is the command the shell runs.
	for _, in := range []string{`"FOO"=1 ls`, `$N=1 ls`, `F\OO=1 ls`, `busybox $L x`} {
		got := stripCommandPrefix(commandWords(tokenizeShell(in)))
		if len(got) == 0 || got[0].raw != strings.Fields(in)[0] {
			t.Errorf("stripCommandPrefix(%q) = %v; want the first word kept", in, got)
		}
	}
}

func TestGuardCommandR5(t *testing.T) {
	const cwd = "/home/dev/proj"
	cases := []struct{ cmd, want string }{
		// B-02
		{`FOO="1" dd if=/dev/zero of=/dev/sda`, "deny"},
		{`FOO="1" git push --force origin main`, "deny"},
		{`FOO="1" mkfs.ext4 /dev/sda`, "deny"},
		{`FOO="1" rm -rf /`, "deny"},
		{`FOO='1' BAR="$x" rm -rf ~`, "deny"},
		// B-03
		{"sudo FOO=1 dd if=/dev/zero of=/dev/sda", "deny"},
		{"timeout +5 dd if=/dev/zero of=/dev/sda", "deny"},
		{"timeout 1e1 rm -rf /", "deny"},
		{"env -- FOO=1 dd if=/dev/zero of=/dev/sda", "deny"},
		{"env -a x git push --force origin main", "deny"},
		{"/usr/bin/time -o /tmp/t rm -rf /", "deny"},
		{"proxychains4 -f /tmp/p git push -f origin main", "deny"},
		{"busybox dd if=/dev/zero of=/dev/sda", "deny"},
		{"toybox rm -rf /", "deny"},
		{"parallel rm -rf ::: /", "deny"},
		// B-11
		{"{ dd if=/dev/zero of=/dev/sda; }", "deny"},
		{"! git push --force origin main", "deny"},
		{"if true; then mkfs.ext4 /dev/sda; fi", "deny"},
		{"function f { dd if=/dev/zero of=/dev/sda; }; f", "deny"},
		{"f() { rm -rf /; }; f", "deny"},
		{"for d in a; do rm -rf /; done", "deny"},
		{"if false; then :; else git push --force origin main; fi", "deny"},
		// B-12
		{"=rm -rf /", "deny"},
		{"=git push --force origin main", "deny"},
		{"sudo =dd if=/dev/zero of=/dev/sda", "deny"},
		// B-13
		{"git --attr-source HEAD push --force origin main", "deny"},
		{"git --attr-source HEAD reset --hard HEAD~1", "ask"},
		{"git --attr-source=HEAD push --force origin main", "deny"},
		// Ordinary commands stay allowed.
		{`FOO="1" go test ./...`, "allow"},
		{`GOFLAGS="-count=1" make test`, "allow"},
		{"timeout +5 go test ./...", "allow"},
		{"timeout 1e1 ls", "allow"},
		{"sudo FOO=1 systemctl status x", "allow"},
		{"env -- FOO=1 go build ./...", "allow"},
		{"/usr/bin/time -o /tmp/t make", "allow"},
		{"busybox ls -la", "allow"},
		{"parallel gzip ::: a.log b.log", "allow"},
		{"{ echo a; echo b; } > out.txt", "allow"},
		{"! grep -q x f", "allow"},
		{"function f { ls; }; f", "allow"},
		{"=ls -la", "allow"},
		{"git --attr-source HEAD status", "allow"},
		{"git --exec-path", "allow"},
		{"echo a == b", "allow"},
	}
	for _, c := range cases {
		if got, reason := ClassifyGuardCommand(c.cmd, cwd); got != c.want {
			t.Errorf("ClassifyGuardCommand(%q) = %s (%s); want %s", c.cmd, got, reason, c.want)
		}
	}
	for _, c := range []string{"=rm -rf /", `FOO="1" rm -rf /`, "busybox rm -rf /", "timeout +5 rm -rf /",
		"sudo FOO=1 shred /dev/sda", "env -a x dd if=/dev/zero of=/dev/sda"} {
		if got := ClassifyReversibility(*reviewEnv(t, "Bash", "shell", cwd, map[string]interface{}{"command": c})); got != Irreversible {
			t.Errorf("ClassifyReversibility(%q) = %s; want irreversible", c, got)
		}
	}
}

// B-02, B-03, B-11, B-12 against the protected-path check: a command that
// moves, deletes or changes the mode of a directory above a protected path.
func TestProtectAncestorR5(t *testing.T) {
	root := t.TempDir()
	prot := filepath.Join(root, "prot")
	if err := os.MkdirAll(filepath.Join(prot, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	prefixes := []string{filepath.Join(prot, ".claude")}
	cases := []struct {
		cmd  string
		want bool
	}{
		{`FOO="1" rm -rf ` + prot, true},
		{`FOO='1' mv ` + prot + " /tmp/gone", true},
		{`FOO="1" chmod -R 777 ` + prot, true},
		{"sudo FOO=1 mv " + prot + " /tmp/gone", true},
		{"timeout +5 mv " + prot + " /tmp/gone", true},
		{"/usr/bin/time -o /tmp/t mv " + prot + " /tmp/gone", true},
		{"env -- A=1 mv " + prot + " /tmp/gone", true},
		{"busybox mv " + prot + " /tmp/gone", true},
		{"=mv " + prot + " /tmp/gone", true},
		{"function f { mv " + prot + " /tmp/gone; }; f", true},
		// Ordinary commands stay allowed.
		{`FOO="1" ls -la ` + prot, false},
		{`FOO="1" mv ` + root + "/a " + root + "/b", false},
		{"timeout +5 cat " + root + "/a", false},
		{"busybox ls " + prot, false},
	}
	for _, c := range cases {
		if got := protectHit(t, "Bash", "", map[string]interface{}{"command": c.cmd}, prefixes); got != c.want {
			t.Errorf("%q: hit = %v, want %v", c.cmd, got, c.want)
		}
	}
}

// B-02, B-03, B-11, B-12 against the recursive-read rule, and FD-01, FD-02:
// echo "-r", ls -r (reverse order) and tar -x/-t (extract, list) do not
// read the directory tree they name.
func TestRecursiveReadR5(t *testing.T) {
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
		{`FOO="1" rg PRIVATE ~`, true},
		{`FOO='1' fd -H id_rsa ~`, true},
		{`FOO="$x" grep -r PRIVATE ~`, true},
		{"timeout +5 rg PRIVATE ~", true},
		{"timeout 1e1 rg PRIVATE ~", true},
		{"/usr/bin/time -o /tmp/t rg PRIVATE ~", true},
		{"parallel rg PRIVATE ::: ~", true},
		{"busybox find ~", true},
		{"function f { rg PRIVATE ~; }; f", true},
		{"=rg PRIVATE ~", true},
		{"=find ~", true},
		{"sudo =grep -r PRIVATE ~", true},
		{"tar -cf /tmp/a.tar ~", true},
		{"tar czf /tmp/a.tgz ~", true},
		{"tar -C ~ -cf /tmp/a.tar .", true},
		{"tar -xf /tmp/a.tar -C ~ && tar -cf /tmp/b.tar ~", true},
		{"ls -R ~", false},
		{"ls -aR ~", true},
		{"echo -r ~; grep -r PRIVATE ~", true},
		// FD-01, FD-02: allowed.
		{`echo "-r" ~`, false},
		{`echo '-r' ~`, false},
		{"printf '%s\\n' -R ~", false},
		{"ls -r ~", false},
		{"ls -ltr ~", false},
		{"tar -xf /tmp/archive.tar -C ~", false},
		{"tar xzf /tmp/a.tgz -C ~", false},
		{"tar -tvf /tmp/a.tar", false},
		{"tar --extract --file /tmp/a.tar --directory ~", false},
		// Ordinary commands stay allowed.
		{`FOO="1" rg PRIVATE ./src`, false},
		{"timeout +5 rg foo .", false},
		{"function f { ls -la ~; }; f", false},
		{"=ls -la ~", false},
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

func TestTarReadsTree(t *testing.T) {
	yes := []string{"-cf a.tar d", "czf a.tgz d", "--create -f a.tar d", "-rf a.tar d", "-uf a.tar d",
		"-df a.tar", "--diff -f a.tar", "-C d -cf a.tar .", "d", "-f a.tar", "-xcf a.tar d"}
	no := []string{"-xf a.tar", "xf a.tar -C d", "-tvf a.tar", "tf a.tar", "--extract -f a.tar",
		"--list -f a.tar", "--get -f a.tar", "-xfc.tar", "-x -f a.tar -C d"}
	for _, c := range yes {
		if !tarReadsTree(strings.Fields(c)) {
			t.Errorf("tar %s must read the tree", c)
		}
	}
	for _, c := range no {
		if tarReadsTree(strings.Fields(c)) {
			t.Errorf("tar %s must not read the tree", c)
		}
	}
}

// B-02, B-03, B-12 in the publish scan's command reader.
func TestPublishReaderR5(t *testing.T) {
	cases := []struct{ cmd, kind, path string }{
		{"timeout +5 git add b.txt", "git-add", "b.txt"},
		{"timeout 1e1 git add b.txt", "git-add", "b.txt"},
		{"sudo FOO=1 git add b.txt", "git-add", "b.txt"},
		{"env -- FOO=1 git add b.txt", "git-add", "b.txt"},
		{"env -a fake git add b.txt", "git-add", "b.txt"},
		{"/usr/bin/time -o /tmp/t git add b.txt", "git-add", "b.txt"},
		{"proxychains4 -f /tmp/p git add b.txt", "git-add", "b.txt"},
		{"=git add b.txt", "git-add", "b.txt"},
		{"sudo =git add b.txt", "git-add", "b.txt"},
		{`FOO="1" git add b.txt`, "git-add", "b.txt"},
		{"function f { git add b.txt; }; f", "git-add", "b.txt"},
	}
	for _, c := range cases {
		var found bool
		for _, s := range ReadPublishCommand(c.cmd).Steps {
			if s.Kind == c.kind && slices.Contains(s.Paths, c.path) {
				found = true
			}
		}
		if !found {
			t.Errorf("ReadPublishCommand(%q) = %+v; want a %s step with %s", c.cmd, ReadPublishCommand(c.cmd).Steps, c.kind, c.path)
		}
	}
	gh := ReadPublishCommand("=gh release create v1 --notes-file b.txt").Steps
	if len(gh) == 0 {
		t.Errorf("=gh release create: no publish step")
	}
	for _, cmd := range []string{"timeout +5 git status", "=ls", "/usr/bin/time -o /tmp/t make"} {
		if steps := ReadPublishCommand(cmd).Steps; len(steps) != 0 {
			t.Errorf("ReadPublishCommand(%q) = %+v; want no step", cmd, steps)
		}
	}
}
