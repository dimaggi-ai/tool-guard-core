package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// TestRecursiveReadHiddenSkippingWalk: ls -R, fd and tree print names and do
// not enter a directory whose name starts with a dot unless an option asks
// for it, so a walk of the home directory does not reach ~/.ssh. Both the
// read_classify policy leaf and the -protect-read-path floor read it the
// same way. A walk that shows hidden entries or follows links, a walk run as
// the superuser by ls, one whose operands come from xargs, a content search
// and a listing that names the hidden directory itself stay denied, and so
// does a denied path that no hidden directory hides.
func TestRecursiveReadHiddenSkippingWalk(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	gh := filepath.Join(home, ".config", "gh")
	secrets := filepath.Join(home, "secrets")
	dotenv := filepath.Join(home, "proj", ".env")
	work := filepath.Join(home, "proj")
	for _, d := range []string{ssh, gh, secrets, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	outer := t.TempDir()

	check := func(prefixes []string, cmd string, want bool) {
		t.Helper()
		denied := &domain.ReadClassify{Require: domain.ReadRequire{DeniedPathPrefixes: prefixes}}
		fired, reason := evalReadTool(t, "Bash", "shell", denied, map[string]interface{}{"command": cmd}, outer)
		if fired != want {
			t.Errorf("%q: fired=%v want=%v reason=%q", cmd, fired, want, reason)
		}
		env := reviewEnv(t, "Bash", "shell", outer, map[string]interface{}{"command": cmd})
		if hit, reason := ViolatesProtectedReadPaths(env, prefixes); hit != want {
			t.Errorf("floor: %q: hit=%v want=%v reason=%q", cmd, hit, want, reason)
		}
	}

	hidden := []string{ssh, gh, dotenv}
	allow := []string{
		"ls -R ~", "ls -lR ~", "ls -lhR $HOME", "ls -R /", "ls -R " + home, "ls -R --color=auto ~",
		"cd && ls -R", "cd; ls -R .", "cd ~/proj && ls -R ..",
		"cd; fd id_rsa", "cd; echo x | fd id_rsa", "fd id_rsa ~", "fd -I id_rsa ~", "fd -e pem . ~",
		"fdfind id_rsa ~", "tree ~", "tree -L 2 ~", "ls -R ~/proj",
		// Assignment and wrapper forms.
		"A=1 ls -R ~", "export A=1; ls -R ~", "env A=1 ls -R ~", "declare -x A=1; fd id_rsa ~",
		"d=~; ls -R $d", "declare -x D=~; tree $D", "nice ls -R ~", "timeout 5 fd id_rsa ~",
		"nohup tree ~", "sudo fd id_rsa ~",
	}
	block := []string{
		// Options that show hidden entries or follow links.
		"ls -laR ~", "ls -R -a ~", "ls -AR ~", "ls -fR ~", "ls --all -R ~", "ls --almost-all -R ~",
		"ls -RL ~", "ls --dereference -R ~", "ls -R $OPTS ~",
		"fd -H id_rsa ~", "fd --hidden id_rsa ~", "fd -u id_rsa ~", "fd -uu id_rsa ~", "fd -L id_rsa ~",
		"fd --follow id_rsa ~", "cd; fd -H id_rsa", "cd; echo x | fd -u id_rsa", "fdfind -H id_rsa ~",
		"tree -a ~", "tree -l ~", "tree -aL 2 ~",
		// The same with assignment and wrapper forms.
		"A=1 ls -aR ~", "export A=1; fd -H id_rsa ~", "env A=1 tree -a ~", "declare -x D=~; ls -AR $D",
		"nice fd -H x ~", "timeout 5 ls -laR ~",
		// BSD and macOS ls list hidden entries as the superuser.
		"sudo ls -R ~", "doas ls -R ~", "sudo -u root ls -R ~",
		// Operands from standard input.
		"cd; echo ~/.ssh | xargs ls -R", "cd; ls | xargs fd x",
		// Walks that enter hidden directories, and content reads.
		"find ~ -name x", "du -sh ~", "du -a ~", "grep -r x ~", "rg x ~", "cd && rg x", "cd && grep -r x .",
		// A walk that starts at or inside the hidden directory.
		"ls -R ~/.ssh", "cd ~/.ssh && ls -R", "fd x ~/.ssh", "tree ~/.ssh", "cat ~/.ssh/id_rsa",
		"ls -la ~/.ssh", "ls -R ~/.config",
		// A glob may match the hidden directory itself.
		"ls -R ~/.*",
	}
	for _, c := range allow {
		check(hidden, c, false)
	}
	for _, c := range block {
		check(hidden, c, true)
	}
	// A denied directory that no hidden entry hides is still reached.
	for _, c := range []string{"ls -R ~", "cd; fd id_rsa", "tree ~", "fd x " + home} {
		check([]string{secrets}, c, true)
	}

	// Run as the superuser, ls -R lists hidden entries on BSD and macOS.
	orig := currentUserIsRoot
	currentUserIsRoot = func() bool { return true }
	t.Cleanup(func() { currentUserIsRoot = orig })
	check(hidden, "ls -R ~", true)
	check(hidden, "fd id_rsa ~", false)
}

func TestHiddenBelow(t *testing.T) {
	cases := []struct {
		pref, root string
		want       bool
	}{
		{"/h/u/.ssh", "/h/u", true},
		{"/h/u/.ssh", "/", true},
		{"/h/u/.ssh/id_rsa", "/h/u", true},
		{"/h/u/.ssh", "/h/u/.ssh", false},
		{"/h/u/.ssh/keys", "/h/u/.ssh", false},
		{"/h/u/.config/gh", "/h/u/.config", false},
		{"/h/u/.config/gh", "/h/u", true},
		{"/h/u/secrets", "/h/u", false},
		{"/h/u/secrets", "/h/u2", false},
		{"/**/.ssh", "/h/u", false},
		{"/h/u/p/.env", "/h/u/p/../p", true},
	}
	for _, c := range cases {
		if got := hiddenBelow(c.pref, c.root); got != c.want {
			t.Errorf("hiddenBelow(%q, %q) = %v, want %v", c.pref, c.root, got, c.want)
		}
	}
}
