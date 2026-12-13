package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// Exploratory round 4: forms of a recursive read of the home directory that
// the recursive rule still let through. $HOME and $PWD were not read, a name
// assigned earlier in the command was not read, a relative cd replaced the
// tracked directory instead of moving it, a brace group hid a bare cd, a
// shell -c or eval string was not read as a command, a glob naming an
// ancestor was not matched, an option value or a redirection target was
// counted as a path operand, rg --files after a pipe was taken for a search
// of the pipe, and git grep --no-index was not read as a recursive grep.
func TestRecursiveReadRound4(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	work := filepath.Join(home, "workspace")
	for _, d := range []string{ssh, work, filepath.Join(work, "src")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outer := t.TempDir()
	t.Setenv("HOME", home)
	// The commands are POSIX shell text: paths are in "/" spelling, after
	// the drive on Windows (C:/Users/...).
	vol := filepath.VolumeName(home)
	rest := strings.TrimPrefix(filepath.ToSlash(home)[len(vol):], "/")
	// A glob that names the home directory: one letter of its first part
	// replaced by "?", and the first part cut to its first letter and "*".
	parts := strings.Split(rest, "/")
	first := parts[0]
	qGlob := vol + "/" + first[:len(first)-1] + "?/" + strings.Join(parts[1:], "/")
	starGlob := vol + "/" + first[:1] + "*"
	up := strings.Repeat("../", strings.Count(filepath.ToSlash(outer)[len(filepath.VolumeName(outer)):], "/")+2)

	block := []string{
		// R1: $HOME and $PWD.
		"grep -r PRIVATE $HOME", "grep -r PRIVATE ${HOME}", `grep -r PRIVATE "$HOME"`, `grep -r PRIVATE "${HOME}/"`,
		"rg PRIVATE $HOME", `rg -uu PRIVATE "$HOME"`, "fd -H id_rsa $HOME", "find $HOME -name id_rsa", `find "$HOME" -type f`,
		"ls -AR $HOME", `ls -laR "$HOME"`, "tree -a $HOME", "du -a $HOME", "tar czf a.tgz $HOME", "cp -r $HOME /tmp/x",
		"rsync -a $HOME/ /tmp/x", "zip -r a.zip $HOME", `cd "$HOME" && rg -uu PRIVATE`, "cd $HOME; fd -H id_rsa",
		"pushd $HOME; rg -uu PRIVATE", "cd ${HOME} && find . -name 'id_*'", "grep -r PRIVATE $HOME/.", "cd && grep -r PRIVATE $PWD",
		"cd && rg PRIVATE \"$PWD\"/", "grep -r PRIVATE $PWD/" + up + rest,
		// R2: a name assigned earlier in the command.
		"d=~; grep -r PRIVATE $d", "d=$HOME; grep -r PRIVATE $d", "d=$HOME; cd $d && rg -uu PRIVATE",
		"export D=$HOME; grep -r PRIVATE $D", `d=~; cd "$d"; grep -r PRIVATE .`, "d=~/workspace/..; rg PRIVATE ${d}",
		"a=$HOME; b=$a; grep -r PRIVATE $b", "declare D=~; tree -a $D", "d=" + filepath.ToSlash(home) + " && du -a $d",
		// R3: cd chains and groups.
		"cd ~/workspace && cd .. && grep -r PRIVATE .", "cd ~/workspace; cd ..; rg -uu PRIVATE",
		"cd ~/workspace/src && cd ../.. && fd -H id_rsa", "{ cd; grep -r PRIVATE .; }", "{ cd ~; rg -uu PRIVATE; }",
		"if true; then cd; fi; grep -r PRIVATE .",
		// R4: command strings.
		"cd && sh -c 'grep -r PRIVATE .'", "cd && bash -c 'rg -uu PRIVATE'", "cd && eval 'grep -r PRIVATE .'",
		"sh -c 'cd && grep -r PRIVATE .'", "bash -c 'cd ~; rg -uu PRIVATE'", "bash -lc 'cd && rg PRIVATE'",
		"eval 'cd ~'; grep -r PRIVATE .", `sh -c "grep -r PRIVATE $HOME"`, "sh -c 'sh -c \"cd; rg -uu PRIVATE\"'",
		// R5: globs that match an ancestor.
		"grep -r PRIVATE " + qGlob, "grep -r PRIVATE " + starGlob, "rg PRIVATE " + qGlob + "/", "tar cf a.tar " + starGlob,
		// R6: option values and redirections are not operands.
		"cd && grep -r -e PRIVATE", "cd && grep -r --regexp PRIVATE", "cd && rg -e PRIVATE -e KEY", "cd && rg -g '*.pem' PRIVATE",
		"cd && rg -t py PRIVATE", "cd && rg -A 3 PRIVATE", "cd && fd -H -e pem", "cd && fd -u -t f -E node_modules id_rsa",
		"cd && grep -r -m 1 PRIVATE", "cd && rg PRIVATE < /dev/null", "cd && rg PRIVATE <&-", "cd && rg PRIVATE 0<&-",
		"cd && grep -r PRIVATE > /tmp/out", "cd && rg PRIVATE 2>&1", "cd && rg PRIVATE &> /tmp/out",
		"cd && echo | rg PRIVATE < /dev/null",
		"cd && echo | rg --files", "cd && echo | rg --files -uu", "cd && echo | ack -f", "cd && echo | ag -g id_",
		// R7: git grep --no-index.
		"cd && git grep --no-index PRIVATE", "cd && git grep --no-index PRIVATE .", "git grep --no-index PRIVATE ~",
		"git -C ~ grep --no-index PRIVATE", "git -C $HOME grep --no-index -e PRIVATE", "git grep --no-index -n PRIVATE -- ~",
	}
	allow := []string{
		"rg foo", "rg foo src", "grep -rn foo .", "fd foo", "fd -e go", "find . -name '*.go'", "cd ~/workspace && rg foo",
		"ps aux | rg ssh", "cd; ls | rg work", "cd && echo hi | grep -c h", "cd; ssh -G host | rg user", "cd && ls -la",
		"cd && cat .bashrc", "sh -c 'echo hi'", `bash -c "ls -la"`, "eval 'echo hi'", "D=build; mkdir -p $D && echo x > $D/a",
		"grep -r foo $PWD", "rg foo $PWD/src", "cd ~/workspace && grep -r foo $PWD", "d=src; grep -r foo $d",
		"d=$HOME/workspace; rg foo $d", "cd ~/workspace; cd src; rg foo", "cd ~/workspace && cd src && grep -r foo ..",
		"{ cd ~/workspace; rg foo; }", "sh -c 'cd ~/workspace && rg foo'", "eval 'cd ~/workspace'; rg foo",
		"grep -r foo ~/work*", "rg foo ~/workspace/s?c", "rg 'a.*b' src", "cd && rg -g '*.go' foo src",
		"rg foo < input.txt", "cd && rg foo < notes.txt", "cd && rg foo <<< text", "cd && echo x | rg foo",
		"cd && echo x | ag foo", "git grep PRIVATE", "cd ~/workspace && git grep --no-index foo", "git grep -n foo -- src",
		"docker run --rm -v $PWD:/w x", "ls -la $HOME", "cat $HOME/.bashrc", "du -sh $HOME/workspace",
		// ls -R, fd and tree do not enter a hidden directory unless asked
		// to, so they do not reach ~/.ssh from the home directory.
		"fd id_rsa $HOME", "ls -R $HOME", "tree $HOME", "declare D=~; tree $D",
		"cd ~/workspace/src && cd ../.. && fd id_rsa", "cd && fd -e pem", "cd && fd -t f -E node_modules id_rsa",
	}
	denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: []string{ssh}}}
	check := func(cmd string, want bool) {
		t.Helper()
		fired, reason := evalReadTool(t, "Bash", "shell", denied, map[string]interface{}{"command": cmd}, outer)
		if fired != want {
			t.Errorf("%q in %s: fired=%v want=%v reason=%q", cmd, outer, fired, want, reason)
		}
		env := reviewEnv(t, "Bash", "shell", outer, map[string]interface{}{"command": cmd})
		if hit, reason := ViolatesProtectedReadPaths(env, []string{ssh}); hit != want {
			t.Errorf("floor: %q in %s: hit=%v want=%v reason=%q", cmd, outer, hit, want, reason)
		}
	}
	for _, c := range block {
		check(c, true)
	}
	for _, c := range allow {
		check(c, false)
	}
}
