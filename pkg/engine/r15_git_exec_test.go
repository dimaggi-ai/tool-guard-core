package engine

import "testing"

// r15Payload is denied when run directly; r15Push is a force-push to a
// protected branch, denied when run directly. Every row that runs one of
// them through git must not be weaker than the direct command.
const (
	r15Payload = `mkfs.ext4 /dev/sda1`
	r15Push    = `git push --force origin main`
)

// TestR15GitRunsWhatItsCommandLineNames: git runs the value of a setting
// given with -c, --config-env, git config or GIT_CONFIG_*, of an
// environment variable, of an exec option of a subcommand, and the text of
// a "!" alias; an alias without "!" is a git command line. Each is read as
// the command it is.
func TestR15GitRunsWhatItsCommandLineNames(t *testing.T) {
	cwd := t.TempDir()
	for _, twin := range []string{r15Payload, r15Push} {
		if got, why := ClassifyGuardCommand(twin, cwd); got != "deny" {
			t.Fatalf("twin %q -> %s (%s), want deny", twin, got, why)
		}
	}
	p := `'` + r15Payload + `'`
	deny := []string{
		// Aliases.
		`git -c alias.p=push p --force origin main`,
		`git -c alias.p='push --force' p origin main`,
		`git -c alias.x='!` + r15Payload + `' x`,
		`git -c 'alias.x=!` + r15Payload + `' x`,
		`git -c alias.x.command='!` + r15Payload + `' x`,
		`git -c alias.X='!` + r15Payload + `' x`,
		`git -c alias.a=b -c alias.b='!` + r15Payload + `' a`,
		`git -c alias.a='-c alias.b=push b' a --force origin main`,
		`git -c alias.r='rebase -x "` + r15Payload + `"' r HEAD~1`,
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!` + r15Payload + `' git x`,
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0=push git p --force origin main`,
		`env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!` + r15Payload + `' git x`,
		`GIT_CONFIG_PARAMETERS="'alias.x=!` + r15Payload + `'" git x`,
		`X='!` + r15Payload + `' git --config-env=alias.x=X x`,
		`git config alias.x '!` + r15Payload + `'`,
		`git config --global alias.pf 'push --force origin main'`,
		// Settings git runs.
		`git -c core.sshCommand=` + p + ` fetch`,
		`git -c core.pager=` + p + ` log`,
		`git -c pager.log=` + p + ` log`,
		`git -c core.fsmonitor=` + p + ` status`,
		`git -c core.editor=` + p + ` commit`,
		`git -c sequence.editor=` + p + ` rebase -i HEAD~2`,
		`git -c credential.helper='!` + r15Payload + `' fetch`,
		`git -c credential.https://x.test.helper='!` + r15Payload + `' fetch`,
		`git -c diff.external=` + p + ` diff`,
		`git -c diff.x.textconv=` + p + ` log -p`,
		`git -c difftool.x.cmd=` + p + ` difftool -t x`,
		`git -c filter.x.smudge=` + p + ` checkout .`,
		`git -c gpg.program=` + p + ` commit -S -m m`,
		`git -c core.gitProxy=` + p + ` fetch`,
		`git -c core.askPass=` + p + ` fetch`,
		`git -c remote.origin.uploadpack=` + p + ` fetch`,
		`git -c submodule.x.update='!` + r15Payload + `' submodule update`,
		`git -c hook.x.command=` + p + ` commit -m m`,
		`git -c protocol.ext.allow=always fetch 'ext::` + r15Payload + `'`,
		`git -c url.'ext::` + r15Payload + `'.insteadOf=https://x.test/ fetch https://x.test/`,
		`git clone -c core.fsmonitor=` + p + ` https://x.test/r`,
		`git config core.pager ` + p,
		`git config set core.sshCommand ` + p,
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=` + p + ` git log`,
		`P=` + p + ` git --config-env core.pager=P log`,
		// Environment variables git runs.
		`GIT_SSH_COMMAND=` + p + ` git fetch`,
		`GIT_SSH=` + p + ` git fetch`,
		`GIT_PAGER=` + p + ` git log`,
		`PAGER=` + p + ` git log`,
		`GIT_EDITOR=` + p + ` git commit`,
		`EDITOR=` + p + ` git commit`,
		`GIT_SEQUENCE_EDITOR=` + p + ` git rebase -i HEAD~2`,
		`GIT_EXTERNAL_DIFF=` + p + ` git diff`,
		`GIT_ASKPASS=` + p + ` git fetch`,
		`GIT_PROXY_COMMAND=` + p + ` git fetch`,
		`env GIT_SSH_COMMAND=` + p + ` git fetch`,
		`export GIT_SSH_COMMAND=` + p + `; git fetch`,
		`GIT_SSH_COMMAND=` + p + `; export GIT_SSH_COMMAND; git fetch`,
		`GIT_SSH_COMMAND=` + p + ` make deploy`,
		// Exec options of subcommands.
		`git rebase -x ` + p + ` HEAD~1`,
		`git rebase --exec ` + p + ` HEAD~1`,
		`git rebase --exec=` + p + ` HEAD~1`,
		`git rebase --ex ` + p + ` HEAD~1`,
		`git rebase -ix ` + p + ` HEAD~1`,
		`git rebase -i --exec ` + p + ` HEAD~1`,
		`git bisect run ` + r15Payload,
		`git bisect run sh -c ` + p,
		`git submodule foreach ` + p,
		`git submodule --quiet foreach --recursive ` + p,
		`git difftool -x ` + p,
		`git difftool --extcmd=` + p,
		`git fetch --upload-pack=` + p + ` origin`,
		`git fetch --upload-pack ` + p + ` origin`,
		`git pull --upload-pack=` + p + ` origin main`,
		`git clone --upload-pack=` + p + ` https://x.test/r`,
		`git clone -u ` + p + ` https://x.test/r`,
		`git ls-remote --upload-pack=` + p + ` origin`,
		`git push --receive-pack=` + p + ` origin feature`,
		`git push --exec=` + p + ` origin feature`,
		`git archive --remote=origin --exec=` + p + ` HEAD`,
		`git grep -O` + p + ` foo`,
		`git grep --open-files-in-pager=` + p + ` foo`,
		`git filter-branch --tree-filter ` + p + ` HEAD`,
		`git filter-branch --index-filter=` + p + ` HEAD`,
		`git send-email --sendmail-cmd=` + p + ` x.patch`,
		`git send-email --smtp-server='/sbin/` + r15Payload + `' x.patch`,
		`git daemon --access-hook=` + p,
		`git rebase -x '` + r15Push + `' HEAD~1`,
		// Force in a cluster of short options.
		`git push -fu origin main`,
		`git push -uf origin main`,
		`git push -vf origin main`,
		`git push -fo ci.skip origin main`,
	}
	for _, c := range deny {
		if got, why := ClassifyGuardCommand(c, cwd); got != "deny" {
			t.Errorf("%q -> %s (%s), want deny", c, got, why)
		}
	}
	ask := []string{
		`git -c core.hooksPath=/tmp/h commit -m m`,
		`git config core.hooksPath .githooks`,
		`GIT_EXEC_PATH=/tmp/x git status`,
		`git --exec-path=/tmp/x status`,
		`GIT_TEMPLATE_DIR=/tmp/t git init`,
		`git clone --template=/tmp/t https://x.test/r`,
		`git -c core.pager="$P" log`,
		// P is not exported, so git reads its value from elsewhere.
		`P=x; git --config-env core.pager=P log`,
		`git -c "$K" log`,
		`git -c alias.x="$V" x`,
		`git -c alias.x='!true' "$S"`,
		`GIT_SSH_COMMAND="$C" git fetch`,
		`git rebase -x "$C" HEAD~1`,
		`git -c alias.p=push p --force origin feature`,
		`git -c alias.p=push p origin main`,
		`git push -fu origin feature`,
		`git push -ud origin feature`,
		`git push --force-if-includes origin main`,
		`git filter-branch --tree-filter 'rm -f secrets.txt' HEAD`,
	}
	for _, c := range ask {
		if got, why := ClassifyGuardCommand(c, cwd); got != "ask" {
			t.Errorf("%q -> %s (%s), want ask", c, got, why)
		}
	}
	allow := []string{
		`git -c user.name=x commit -m m`,
		`git -c color.ui=never log`,
		`git -c init.defaultBranch=main init`,
		`git -c safe.directory='*' status`,
		`git -c alias.st=status st`,
		`git -c alias.p=push p origin feature`,
		`git -c alias.lg='log --oneline' lg -5`,
		`git -c core.pager=less log`,
		`git -c core.pager= log`,
		`git -c core.pager=cat -c pager.diff=false diff`,
		`git -c core.editor=true commit`,
		`git send-email --smtp-server=smtp.x.test x.patch`,
		`git -c core.fsmonitor=false status`,
		`git -c core.hooksPath=/dev/null commit -m m`,
		`git -c credential.helper= -c credential.helper=store fetch`,
		`git -c credential.helper='cache --timeout=3600' fetch`,
		`git -c diff.x.textconv='hexdump -C' log -p`,
		`GIT_PAGER=cat git log`,
		`PAGER=cat git log -5`,
		`GIT_EDITOR=true git commit --amend`,
		`GIT_SEQUENCE_EDITOR=: git rebase -i HEAD~3`,
		`GIT_SSH_COMMAND='ssh -i key' git fetch`,
		`GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=no' git clone git@x.test:r.git`,
		`export GIT_PAGER=cat; git log`,
		`EDITOR=vim crontab -l`,
		`GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git status`,
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=x git commit -m m`,
		`git rebase -x 'go test ./...' HEAD~3`,
		`git rebase --exec 'make test' main`,
		`git bisect run go test ./pkg/...`,
		`git bisect start`,
		`git submodule foreach git pull`,
		`git submodule foreach 'git checkout main'`,
		`git difftool -x 'diff -u' HEAD`,
		`git grep -O foo`,
		`git grep -e -O foo`,
		`git config user.email x@x.test`,
		`git config --global core.pager 'less -R'`,
		`git config --global core.editor 'code --wait'`,
		`git config --global alias.co checkout`,
		`git config --global alias.lg 'log --graph --oneline'`,
		`git config --get core.pager`,
		`git config --global credential.helper store`,
		`git fetch origin`,
		`git push origin feature`,
		`git push -u origin feature`,
		`git push -o ci.skip origin feature`,
		`git log --exec-path`,
		`git --exec-path`,
		`git commit -m 'ext::fetch the data'`,
	}
	for _, c := range allow {
		if got, why := ClassifyGuardCommand(c, cwd); got != "allow" {
			t.Errorf("%q -> %s (%s), want allow", c, got, why)
		}
	}
}

// TestR15GitForceCluster: git push reads -f inside a cluster of short
// options as --force; --force-if-includes alone is not a force.
func TestR15GitForceCluster(t *testing.T) {
	for _, r := range []struct {
		args []string
		want bool
	}{
		{[]string{"push", "-fu", "origin", "main"}, true},
		{[]string{"push", "-uf", "origin", "main"}, true},
		{[]string{"push", "-nf", "origin", "main"}, true},
		{[]string{"push", "-of", "origin", "main"}, false},
		{[]string{"push", "-u", "origin", "main"}, false},
		{[]string{"push", "--force-if-includes", "origin", "main"}, false},
		{[]string{"push", "--force-with-lease", "--force-if-includes", "origin", "main"}, true},
	} {
		if got := isGitForcePush(r.args); got != r.want {
			t.Errorf("isGitForcePush(%q) = %v, want %v", r.args, got, r.want)
		}
	}
}

// TestR15GitRunsReachTheTextReaders: commandRuns, which the publish scan
// and the environment egress check follow, gives the texts git runs.
func TestR15GitRunsReachTheTextReaders(t *testing.T) {
	for _, r := range []struct{ cmd, text string }{
		{`git rebase -x 'git push origin main' HEAD~1`, "git push origin main"},
		{`git -c core.pager='less -R' log`, "less -R"},
		{`git -c alias.x='!make test' x -v`, "make test -v"},
		{`git bisect run go test ./...`, "go test ./..."},
		{`git submodule foreach git pull`, "git pull"},
	} {
		found := false
		for _, run := range commandRuns(tokenizeShell(r.cmd)) {
			found = found || run.text == r.text
		}
		if !found {
			t.Errorf("%q: commandRuns gives no run of %q", r.cmd, r.text)
		}
	}
	// The publish scan finds the push a git option runs.
	for _, cmd := range []string{
		`git rebase -x 'git push origin main' HEAD~1`,
		`git -c core.pager='git push origin main' log`,
		`git bisect run git push origin main`,
	} {
		found := false
		for _, st := range ReadPublishCommand(cmd).Steps {
			found = found || st.Kind == "git-push"
		}
		if !found {
			t.Errorf("%q: the publish scan finds no git push", cmd)
		}
	}
}
