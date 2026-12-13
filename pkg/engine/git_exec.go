package engine

import (
	"path/filepath"
	"slices"
	"strings"
)

// Git runs other programs, and a git command line can name them: a setting
// given with -c, --config-env, `git config` or the GIT_CONFIG_* environment
// variables (core.pager, core.sshCommand, an alias that starts with "!"), an
// environment variable (GIT_SSH_COMMAND, GIT_PAGER, GIT_EDITOR), an option
// of a subcommand (rebase -x, bisect run, fetch --upload-pack) and an ext::
// URL. An alias that does not start with "!" names another git command line,
// which git runs in place of the alias: `git -c alias.p=push p --force` is a
// force-push.
//
// readGitCall is the one reading of all of that. It returns the git command
// lines a call runs and the command texts it runs. The guard checks both as
// it checks any command (guardGitCall); commandRuns gives the texts to the
// other readers that follow the text a command runs (the publish scan, the
// environment egress check).
//
// It does not read a configuration file (the repository's, ~/.gitconfig,
// GIT_CONFIG_GLOBAL, include.path): a value written there earlier is out of
// reach of any reader of the command text, as a script written earlier is.

// gitValueKind is how git uses the value of a setting or an environment
// variable.
type gitValueKind int

const (
	// gitValText: git runs the value, as shell text or as a program.
	gitValText gitValueKind = iota + 1
	// gitValHelper: a credential helper. "!TEXT" is shell text, a path is
	// a program, and NAME runs git credential-NAME.
	gitValHelper
	// gitValBang: shell text when the value starts with "!"
	// (submodule.NAME.update); any other value is a word git reads.
	gitValBang
	// gitValPath: a program when the value is an absolute path
	// (sendemail.smtpServer); any other value is a host name.
	gitValPath
	// gitValDir: a directory git runs hooks or its own programs from.
	gitValDir
	// gitValAlias: a git alias (readGitCall).
	gitValAlias
)

// gitCommandKeys are the settings whose value git runs. A pattern is
// section.name, section.*.name (any subsection) or section.?.name (with or
// without a subsection); a name of "*" is any name. Sections and names match
// case-insensitively, as git reads them. A setting no row matches is a value
// git does not run (user.name, color.ui, init.defaultBranch, safe.directory)
// and is not read. Any value that is an ext:: URL is read as well
// (gitExtText).
var gitCommandKeys = []struct {
	pattern string
	kind    gitValueKind
}{
	{"alias.*", gitValAlias},
	{"alias.*.command", gitValAlias},
	{"core.sshcommand", gitValText},
	{"core.pager", gitValText},
	{"pager.*", gitValText},
	{"core.editor", gitValText},
	{"sequence.editor", gitValText},
	{"core.fsmonitor", gitValText},
	{"core.askpass", gitValText},
	{"core.gitproxy", gitValText},
	{"core.alternaterefscommand", gitValText},
	{"core.hookspath", gitValDir},
	{"init.templatedir", gitValDir},
	{"credential.?.helper", gitValHelper},
	{"diff.external", gitValText},
	{"diff.*.command", gitValText},
	{"diff.*.textconv", gitValText},
	{"difftool.*.cmd", gitValText},
	{"difftool.*.path", gitValText},
	{"mergetool.*.cmd", gitValText},
	{"mergetool.*.path", gitValText},
	{"merge.*.driver", gitValText},
	{"filter.*.clean", gitValText},
	{"filter.*.smudge", gitValText},
	{"filter.*.process", gitValText},
	{"gpg.program", gitValText},
	{"gpg.*.program", gitValText},
	{"gpg.ssh.defaultkeycommand", gitValText},
	{"gc.recentobjectshook", gitValText},
	{"hook.*.command", gitValText},
	{"uploadpack.packobjectshook", gitValText},
	{"remote.*.uploadpack", gitValText},
	{"remote.*.receivepack", gitValText},
	{"sendemail.?.tocmd", gitValText},
	{"sendemail.?.cccmd", gitValText},
	{"sendemail.?.headercmd", gitValText},
	{"sendemail.?.sendmailcmd", gitValText},
	{"sendemail.?.smtpserver", gitValPath},
	{"trailer.*.command", gitValText},
	{"trailer.*.cmd", gitValText},
	{"submodule.*.update", gitValBang},
	{"browser.*.cmd", gitValText},
	{"browser.*.path", gitValText},
	{"man.*.cmd", gitValText},
	{"man.*.path", gitValText},
	{"guitool.*.cmd", gitValText},
	{"instaweb.httpd", gitValText},
}

// commandEnvRead says how a program reads the value of a variable of
// commandEnv.
type commandEnvRead int

const (
	// envText: the value is a shell text, or a program with its arguments.
	envText commandEnvRead = iota
	// envDir: the value is a directory git runs programs from.
	envDir
	// envPipe: less runs the value after a leading "|", "||" or "-".
	envPipe
	// envList: the value is a list of texts separated by ":"; the
	// program runs the first one that works.
	envList
	// envShell: the value is the shell a program runs commands with; a
	// value that names a shell is left alone.
	envShell
	// envOpts: the value holds options of progs[0], read as its command
	// line (FZF_DEFAULT_OPTS='--bind x:execute(TEXT)', LESS='+!TEXT').
	envOpts
)

// commandEnvVar is a variable of commandEnv: how its value is read, and
// the programs that read it.
type commandEnvVar struct {
	read  commandEnvRead
	progs []string
}

// commandEnv are the environment variables whose value a program runs as
// a command, with the programs that read them. A value the guard reads is
// checked for any command: a script may run one of the programs. A value
// it cannot read counts when the command is one of the programs, or the
// name starts with GIT_ (any git that the command runs reads it).
// GIT_CONFIG_PARAMETERS and GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n give git
// settings (gitEnvSettings), read with gitCommandKeys.
var commandEnv = map[string]commandEnvVar{
	"GIT_SSH_COMMAND": {envText, []string{"git"}}, "GIT_SSH": {envText, []string{"git"}},
	"GIT_PAGER": {envText, []string{"git"}}, "GIT_EDITOR": {envText, []string{"git"}},
	"GIT_SEQUENCE_EDITOR": {envText, []string{"git"}}, "GIT_EXTERNAL_DIFF": {envText, []string{"git"}},
	"GIT_ASKPASS": {envText, []string{"git"}}, "GIT_PROXY_COMMAND": {envText, []string{"git"}},
	"GIT_EXEC_PATH": {envDir, []string{"git"}}, "GIT_TEMPLATE_DIR": {envDir, []string{"git"}},
	"SSH_ASKPASS":         {envText, []string{"git", "ssh", "ssh-add", "scp", "sftp"}},
	"PAGER":               {envText, []string{"git", "man", "gh", "systemctl", "journalctl", "psql"}},
	"MANPAGER":            {envText, []string{"man"}},
	"EDITOR":              {envText, editorProgs},
	"VISUAL":              {envText, editorProgs},
	"LESSOPEN":            {envPipe, []string{"less", "git", "man"}},
	"LESSCLOSE":           {envPipe, []string{"less", "git", "man"}},
	"LESS":                {envOpts, []string{"less", "git", "man"}},
	"BROWSER":             {envList, []string{"xdg-open", "gh", "sensible-browser", "python", "python3", "git"}},
	"RSYNC_RSH":           {envText, []string{"rsync"}},
	"RSYNC_CONNECT_PROG":  {envText, []string{"rsync"}},
	"FZF_DEFAULT_COMMAND": {envText, []string{"fzf"}},
	"FZF_DEFAULT_OPTS":    {envOpts, []string{"fzf"}},
	"MANOPT":              {envOpts, []string{"man"}},
	"MAKEFLAGS":           {envOpts, []string{"make", "gmake"}},
	"GNUMAKEFLAGS":        {envOpts, []string{"make", "gmake"}},
	"SHELL": {envShell, []string{"vim", "vi", "nvim", "view", "ex", "less", "script", "tmux", "screen",
		"sudo", "su", "xterm"}},
	// gh help environment: GH_EDITOR, GH_BROWSER and GH_PAGER come before
	// EDITOR, BROWSER and PAGER.
	"GH_EDITOR": {envText, []string{"gh"}}, "GH_BROWSER": {envText, []string{"gh"}},
	"GH_PAGER": {envText, []string{"gh"}},
	// kubectl edit --help.
	"KUBE_EDITOR": {envText, []string{"kubectl"}},
	// systemctl(1), journalctl(1) and the other systemd tools.
	"SYSTEMD_PAGER":  {envText, systemdPagerProgs},
	"SYSTEMD_EDITOR": {envText, []string{"systemctl"}},
	// bat(1).
	"BAT_PAGER": {envText, []string{"bat", "batcat"}},
	// sudo(8): sudoedit runs SUDO_EDITOR, -A runs SUDO_ASKPASS.
	"SUDO_EDITOR": {envText, []string{"sudo", "sudoedit"}}, "SUDO_ASKPASS": {envText, []string{"sudo"}},
	// borg(1): BORG_RSH is the ssh command, BORG_PASSCOMMAND prints the
	// passphrase.
	"BORG_RSH": {envText, []string{"borg"}}, "BORG_PASSCOMMAND": {envText, []string{"borg"}},
}

// commandEnvSuffixes are the endings of the names programs give the
// variables whose value they run: TOOL_EDITOR, TOOLEDITOR (HGEDITOR,
// CVSEDITOR), TOOL_PAGER, TOOL_BROWSER, TOOL_ASKPASS, TOOL_RSH (CVS_RSH),
// TOOL_SSH, TOOL_SSH_COMMAND, TOOL_PASSCOMMAND and TOOL_PASSWORD_COMMAND. A
// variable with such a name that commandEnv does not list is read as a
// shell text when the guard can read its value, for any command, as the
// values of commandEnv are: a value that runs nothing harmful (a program
// name, less -R) stays allowed. A value it cannot read counts only for the
// variables of commandEnv, whose programs are known.
var commandEnvSuffixes = []string{"EDITOR", "PAGER", "BROWSER", "ASKPASS", "_RSH", "_SSH", "_SSH_COMMAND",
	"PASSCOMMAND", "PASSWORD_COMMAND"}

// commandEnvLookup returns how a program reads the variable name: its row
// of commandEnv, or a text that no known program reads for a name that
// ends with one of commandEnvSuffixes.
func commandEnvLookup(name string) (commandEnvVar, bool) {
	if ev, ok := commandEnv[name]; ok {
		return ev, true
	}
	for _, s := range commandEnvSuffixes {
		if strings.HasSuffix(name, s) {
			return commandEnvVar{read: envText}, true
		}
	}
	return commandEnvVar{}, false
}

// editorProgs are the programs that run EDITOR or VISUAL.
var editorProgs = []string{"git", "crontab", "visudo", "sudoedit", "sudo", "gh", "vipw", "vigr", "less",
	"kubectl", "systemctl"}

// systemdPagerProgs are the systemd tools whose manual page documents
// SYSTEMD_PAGER.
var systemdPagerProgs = []string{"systemctl", "journalctl", "loginctl", "machinectl", "timedatectl", "homectl",
	"portablectl", "userdbctl", "systemd-analyze", "localectl"}

// gitOptSpec describes the options of a git subcommand whose value git
// runs. Short options are read in a cluster as git's option parser reads
// them (-ix CMD, -xCMD).
type gitOptSpec struct {
	// vals are the short options that take a value: the rest of the word,
	// or the next word. opt are those whose value can only be the rest of
	// the word. run are the ones of vals or opt whose value git runs, and
	// cfg the one whose value is a setting (clone -c).
	vals, opt, run, cfg string
	// long are the long options whose value git runs, given as --NAME=V
	// or --NAME V; longOpt those whose value can only follow "=". paths
	// are the long options whose value is a program when it is an absolute
	// path, dirs those whose value is a directory of hooks, and cfgLong
	// the one whose value is a setting. git accepts a long option by any
	// prefix that names one option; any prefix of these names is read as
	// the option.
	long, longOpt, paths, dirs []string
	cfgLong                    string
}

// gitExecOpts are the subcommands with options whose value git runs. bisect
// run and submodule foreach, which run their trailing words, are read by
// gitTrailingText.
var gitExecOpts = map[string]gitOptSpec{
	"rebase":        {vals: "xsXC", opt: "Sr", run: "x", long: []string{"exec"}},
	"difftool":      {vals: "tx", run: "x", long: []string{"extcmd"}},
	"fetch":         {vals: "jo", long: []string{"upload-pack"}},
	"pull":          {vals: "sXo", opt: "rSj", long: []string{"upload-pack"}},
	"clone":         {vals: "jobuc", run: "u", cfg: "c", long: []string{"upload-pack"}, dirs: []string{"template"}, cfgLong: "config"},
	"init":          {dirs: []string{"template"}},
	"ls-remote":     {vals: "o", long: []string{"upload-pack", "exec"}},
	"fetch-pack":    {long: []string{"upload-pack", "exec"}},
	"push":          {vals: "o", long: []string{"receive-pack", "exec"}},
	"send-pack":     {long: []string{"receive-pack", "exec"}},
	"archive":       {vals: "o", long: []string{"exec"}},
	"grep":          {vals: "efABCm", opt: "O", run: "O", longOpt: []string{"open-files-in-pager"}},
	"filter-branch": {vals: "d", long: []string{"setup", "env-filter", "tree-filter", "index-filter", "parent-filter", "msg-filter", "commit-filter", "tag-name-filter"}},
	"send-email":    {long: []string{"to-cmd", "cc-cmd", "header-cmd", "sendmail-cmd"}, paths: []string{"smtp-server"}},
	"daemon":        {long: []string{"access-hook"}},
	"instaweb":      {vals: "dbpm", run: "d", long: []string{"httpd"}},
}

// gitSetting is one setting a git command line gives.
type gitSetting struct {
	key string
	val shellToken
	// keyUnread: the name comes from an expansion the guard cannot read.
	keyUnread bool
	// written: git config writes the setting for later calls.
	written bool
}

// gitCall is what a git command line runs (readGitCall).
type gitCall struct {
	// readings are the git command lines (the words after "git") the call
	// runs: as written, then after each alias git expands.
	readings [][]shellToken
	// runs are the command texts git runs; aliasRuns those of "!" aliases.
	runs, aliasRuns []shellRun
	// dirs name the settings and options that point git at a directory it
	// runs hooks or programs from.
	dirs []string
	// keyUnread: a setting whose name the guard cannot read.
	// aliasUnread: the subcommand may be an alias whose value, or the
	// subcommand itself, the guard cannot read.
	keyUnread, aliasUnread bool
	settings               []gitSetting
}

// gitMaxAliases bounds the aliases readGitCall expands in one call; git
// stops at a loop.
const gitMaxAliases = 8

// gitDashedCmds are the git commands, besides gitPushProgs and the ones of
// gitExecOpts, that the guard reads and that git installs as a program
// git-NAME in its exec path (gitArgv).
var gitDashedCmds = map[string]bool{
	"bisect": true, "submodule": true, "config": true, "reset": true,
	"clean": true, "branch": true, "filter-branch": true, "filter-repo": true,
	"update-ref": true,
}

// gitArgv returns the words after "git" that the command words run: the
// words after git itself, or, for a dashed git program, its command name
// and the words after it. git installs its commands as git-NAME in its exec
// path (/usr/lib/git-core/git-send-pack) and runs NAME when called by that
// name, so /usr/lib/git-core/git-push --force is git push --force. Only the
// commands the guard reads are mapped; another git-NAME program (git-lfs) is
// its own program.
func gitArgv(words []shellToken) ([]shellToken, bool) {
	if len(words) == 0 || words[0].unresolved {
		return nil, false
	}
	prog := filepath.Base(words[0].value)
	if prog == "git" {
		return words[1:], true
	}
	name, ok := strings.CutPrefix(prog, "git-")
	if !ok {
		return nil, false
	}
	if _, exec := gitExecOpts[name]; !exec && !gitPushProgs[name] && !gitDashedCmds[name] {
		return nil, false
	}
	return append([]shellToken{plainWord(name)}, words[1:]...), true
}

// readGitCall reads `git ARGS` run with the assignments env before it
// (GIT_SSH_COMMAND=… git fetch, env GIT_PAGER=… git log).
func readGitCall(env, args []shellToken) gitCall {
	c := readGitEnv(env, true)
	vals := map[string]shellToken{}
	for _, w := range env {
		if name, v, ok := gitEnvWord(w); ok {
			vals[name] = v
		}
	}
	var head []shellToken
	argv := args
	expanded := map[string]bool{}
	for {
		i := c.globals(argv, vals)
		head = append(head, argv[:i]...)
		c.readings = append(c.readings, append(slices.Clip(head), argv[i:]...))
		if i >= len(argv) {
			break
		}
		sub, rest := argv[i], argv[i+1:]
		c.subcommand(sub, rest)
		name, val, found := c.alias(sub)
		if !found {
			break
		}
		if val.unresolved {
			c.aliasUnread = true
			break
		}
		if text, ok := strings.CutPrefix(val.value, "!"); ok {
			// git runs the text with the arguments after the alias
			// appended ("$@").
			c.aliasRuns = append(c.aliasRuns, shellRun{
				text: strings.TrimSpace(text + " " + pubRawJoin(rest)), what: "a git alias", fresh: true,
				src: append([]shellToken{val}, rest...),
			})
			break
		}
		if expanded[name] || len(expanded) >= gitMaxAliases {
			break
		}
		expanded[name] = true
		argv = append(gitSplitCmdline(val.value), rest...)
	}
	for _, s := range c.settings {
		c.judge(s)
	}
	return c
}

// readGitEnv reads the assignments env: the variables of commandEnv and
// the settings of GIT_CONFIG_PARAMETERS and GIT_CONFIG_KEY_n. git: the
// command they are given to is git.
func readGitEnv(env []shellToken, git bool) gitCall {
	prog := ""
	if git {
		prog = "git"
	}
	return readCommandEnv(env, prog)
}

// readCommandEnv reads the assignments env given to the program prog ("":
// a command that is not known to read them): the values of commandEnv
// that it runs, and the git settings of GIT_CONFIG_PARAMETERS and
// GIT_CONFIG_KEY_n. A value the guard cannot read counts when prog reads
// the variable or the name starts with GIT_.
func readCommandEnv(env []shellToken, prog string) gitCall {
	var c gitCall
	git := prog == "git"
	for _, w := range env {
		name, v, ok := gitEnvWord(w)
		if !ok {
			continue
		}
		ev, ok := commandEnvLookup(name)
		if !ok {
			continue
		}
		reads := slices.Contains(ev.progs, prog) || strings.HasPrefix(name, "GIT_")
		if v.unresolved && (strings.TrimSpace(v.value) == "" || ev.progs == nil) && !reads {
			continue
		}
		c.envValue(name, ev, v, reads)
	}
	var lone []shellToken
	c.settings, lone = gitEnvSettings(env)
	for _, v := range lone {
		// A GIT_CONFIG_VALUE_n whose key another command set: a value git
		// may run.
		if !v.unresolved {
			c.value("GIT_CONFIG_VALUE", gitValText, plainWord(strings.TrimPrefix(v.value, "!")))
		}
	}
	if !git {
		for _, s := range c.settings {
			c.judge(s)
		}
		c.settings = nil
	}
	return c
}

// gitEnvWord returns NAME and the value of an assignment word NAME=VALUE.
// The name is read from the value of the word, so a quoted word that env
// takes as an assignment (env 'GIT_PAGER=less -R' git log) counts.
func gitEnvWord(w shellToken) (string, shellToken, bool) {
	name, _, ok := strings.Cut(w.value, "=")
	if !ok || !guardIsName(name) {
		return "", shellToken{}, false
	}
	return name, gitWordAfter(w, len(name)+1), true
}

// gitEnvSettings returns the settings that GIT_CONFIG_PARAMETERS and the
// GIT_CONFIG_KEY_n, GIT_CONFIG_VALUE_n pairs of env give, and the values of
// the GIT_CONFIG_VALUE_n with no key among env (lone).
func gitEnvSettings(env []shellToken) (out []gitSetting, lone []shellToken) {
	keys, vals := map[string]shellToken{}, map[string]shellToken{}
	var order []string
	for _, w := range env {
		name, v, ok := gitEnvWord(w)
		if !ok {
			continue
		}
		switch {
		case name == "GIT_CONFIG_PARAMETERS":
			if v.unresolved {
				out = append(out, gitSetting{keyUnread: true})
				continue
			}
			for _, t := range tokenizeShell(v.value) {
				if t.kind == tokWord {
					out = append(out, gitSettingWord(t))
				}
			}
		case strings.HasPrefix(name, "GIT_CONFIG_KEY_"):
			n := name[len("GIT_CONFIG_KEY_"):]
			if _, ok := keys[n]; !ok {
				order = append(order, n)
			}
			keys[n] = v
		case strings.HasPrefix(name, "GIT_CONFIG_VALUE_"):
			vals[name[len("GIT_CONFIG_VALUE_"):]] = v
		}
	}
	for _, n := range order {
		k := keys[n]
		if k.unresolved {
			out = append(out, gitSetting{keyUnread: true})
			continue
		}
		out = append(out, gitSetting{key: k.value, val: vals[n]})
	}
	for n, v := range vals {
		if _, paired := keys[n]; !paired {
			lone = append(lone, v)
		}
	}
	return out, lone
}

// globals reads the options before the subcommand of argv and returns the
// index of the subcommand.
func (c *gitCall) globals(argv []shellToken, env map[string]shellToken) int {
	i := 0
	for i < len(argv) {
		w := argv[i]
		v := w.value
		if !strings.HasPrefix(v, "-") || v == "-" {
			break
		}
		switch {
		case v == "-c":
			if i+1 < len(argv) {
				c.settings = append(c.settings, gitSettingWord(argv[i+1]))
			}
			i += 2
			continue
		case v == "--config-env":
			if i+1 < len(argv) {
				c.configEnv(argv[i+1], env)
			}
			i += 2
			continue
		case strings.HasPrefix(v, "--config-env="):
			c.configEnv(gitWordAfter(w, len("--config-env=")), env)
		case strings.HasPrefix(v, "--exec-path="):
			if d := gitWordAfter(w, len("--exec-path=")); d.unresolved || d.value != "" {
				c.dirs = append(c.dirs, "--exec-path")
			}
		case gitValueOpts[v]:
			i += 2
			continue
		}
		i++
	}
	return min(i, len(argv))
}

// configEnv reads --config-env=KEY=ENVVAR: the value of KEY is that of
// ENVVAR, read from env when the command sets it there.
func (c *gitCall) configEnv(w shellToken, env map[string]shellToken) {
	if w.unresolved {
		c.keyUnread = true
		return
	}
	k, name, _ := strings.Cut(w.value, "=")
	v, ok := env[name]
	if !ok {
		v = shellToken{kind: tokWord, unresolved: true, marked: string(rune(shellUnresolvedMark))}
	}
	c.settings = append(c.settings, gitSetting{key: k, val: v})
}

// alias returns the alias the subcommand word names among the settings, the
// last one given as git reads them. found is also true, with an unresolved
// value, when the subcommand is a word the guard cannot read and the call
// defines an alias.
func (c *gitCall) alias(sub shellToken) (name string, val shellToken, found bool) {
	unread := shellToken{kind: tokWord, unresolved: true}
	for k := len(c.settings) - 1; k >= 0; k-- {
		s := c.settings[k]
		if s.keyUnread {
			continue
		}
		n, ok := gitAliasName(s.key)
		if !ok {
			continue
		}
		if sub.unresolved {
			return "", unread, true
		}
		if n == sub.value || !strings.Contains(s.key[len("alias."):], ".") && strings.EqualFold(n, sub.value) {
			return n, s.val, true
		}
	}
	return "", shellToken{}, false
}

// gitAliasName returns the alias an alias.NAME or alias.NAME.command key
// defines.
func gitAliasName(key string) (string, bool) {
	sec, sub, name, ok := gitKeyParts(key)
	if !ok || sec != "alias" {
		return "", false
	}
	if sub == "" {
		return name, true
	}
	if name == "command" {
		return sub, true
	}
	return "", false
}

// subcommand reads the options and operands of `git SUB ARGS` that git runs
// or reads as settings.
func (c *gitCall) subcommand(subw shellToken, args []shellToken) {
	if subw.unresolved {
		return
	}
	sub := subw.value
	for _, a := range args {
		if t, ok := gitExtText(a); ok {
			c.runs = append(c.runs, t)
		}
	}
	switch sub {
	case "bisect", "submodule":
		if t, ok := gitTrailingText(sub, args); ok {
			c.runs = append(c.runs, t)
		}
		return
	case "config":
		c.settings = append(c.settings, gitConfigWrites(args)...)
		return
	}
	spec, ok := gitExecOpts[sub]
	if !ok {
		return
	}
	what := "git " + sub
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.value
		if v == "--" {
			break
		}
		if name, ok := strings.CutPrefix(v, "--"); ok {
			name, _, eq := strings.Cut(name, "=")
			val := func() (shellToken, bool) {
				if eq {
					return gitWordAfter(w, len(name)+3), true
				}
				if i+1 < len(args) {
					i++
					return args[i], true
				}
				return shellToken{}, false
			}
			switch {
			case gitLongMatch(name, spec.long):
				if t, ok := val(); ok {
					c.runs = append(c.runs, gitTextRun(t, what))
				}
			case eq && gitLongMatch(name, spec.longOpt):
				c.runs = append(c.runs, gitTextRun(gitWordAfter(w, len(name)+3), what))
			case gitLongMatch(name, spec.paths):
				if t, ok := val(); ok && (t.unresolved || strings.HasPrefix(t.value, "/")) {
					c.runs = append(c.runs, gitTextRun(t, what))
				}
			case gitLongMatch(name, spec.dirs):
				if t, ok := val(); ok && (t.unresolved || t.value != "") {
					c.dirs = append(c.dirs, what+" --"+name)
				}
			case spec.cfgLong != "" && gitLongMatch(name, []string{spec.cfgLong}):
				if t, ok := val(); ok {
					c.settings = append(c.settings, gitSettingWord(t))
				}
			}
			continue
		}
		if len(v) < 2 || v[0] != '-' {
			continue
		}
		for j := 1; j < len(v); j++ {
			ch := v[j]
			takes := strings.IndexByte(spec.vals, ch) >= 0
			if !takes && strings.IndexByte(spec.opt, ch) < 0 {
				continue
			}
			var t shellToken
			has := false
			switch {
			case j+1 < len(v):
				t, has = gitWordAfter(w, j+1), true
			case takes && i+1 < len(args):
				i++
				t, has = args[i], true
			}
			switch {
			case !has:
			case strings.IndexByte(spec.run, ch) >= 0:
				c.runs = append(c.runs, gitTextRun(t, what))
			case strings.IndexByte(spec.cfg, ch) >= 0:
				c.settings = append(c.settings, gitSettingWord(t))
			}
			break
		}
	}
}

// gitLongMatch reports whether the long option name (without "--") is one
// of names or a prefix of one, as git accepts an abbreviation.
func gitLongMatch(name string, names []string) bool {
	if len(name) < 2 {
		return false
	}
	for _, n := range names {
		if strings.HasPrefix(n, name) {
			return true
		}
	}
	return false
}

// gitTrailingText returns the command text of git bisect run CMD [ARGS] and
// git submodule [--quiet] foreach [--recursive] [--] CMD [ARGS].
func gitTrailingText(sub string, args []shellToken) (shellRun, bool) {
	i := 0
	skip := func() {
		for i < len(args) && strings.HasPrefix(args[i].value, "-") && !args[i].unresolved {
			if args[i].value == "--" {
				i++
				return
			}
			i++
		}
	}
	verb := "run"
	if sub == "submodule" {
		verb = "foreach"
		skip()
	}
	if i >= len(args) || args[i].unresolved || args[i].value != verb {
		return shellRun{}, false
	}
	i++
	if sub == "submodule" {
		skip()
	}
	if i >= len(args) {
		return shellRun{}, false
	}
	run := shellRun{what: "git " + sub + " " + verb, fresh: true, src: args[i:]}
	parts := make([]string, 0, len(args)-i)
	for _, w := range args[i:] {
		run.unread = run.unread || w.unresolved
		parts = append(parts, w.value)
	}
	run.text = strings.Join(parts, " ")
	return run, true
}

// gitExtText returns the command an ext:: URL runs (git-remote-ext): the
// words after "ext::", with "% " standing for a space inside a word.
func gitExtText(w shellToken) (shellRun, bool) {
	rest, ok := strings.CutPrefix(w.value, "ext::")
	if !ok {
		return shellRun{}, false
	}
	return shellRun{text: strings.ReplaceAll(rest, "% ", " "), unread: w.unresolved, what: "a git ext:: URL", fresh: true, src: []shellToken{w}}, true
}

// gitConfigValueOpts are the options of git config that take the next
// word as their value.
var gitConfigValueOpts = map[string]bool{
	"-f": true, "--file": true, "--blob": true, "--type": true, "--default": true,
	"--comment": true, "--value": true,
}

// gitConfigWrites returns the setting `git config [OPTIONS] KEY VALUE` or
// `git config set [OPTIONS] KEY VALUE` writes. The value is read as the
// value of a setting given with -c is: git runs it on a later call.
func gitConfigWrites(args []shellToken) []gitSetting {
	var pos []shellToken
	for i := 0; i < len(args); i++ {
		v := args[i].value
		switch {
		case args[i].unresolved && !strings.HasPrefix(v, "-"):
			pos = append(pos, args[i])
		case v == "--":
			pos = append(pos, args[i+1:]...)
			i = len(args)
		case gitConfigValueOpts[v]:
			i++
		case strings.HasPrefix(v, "--get") || strings.HasPrefix(v, "--unset") || v == "-l" || v == "--list" ||
			v == "-e" || v == "--edit" || v == "--rename-section" || v == "--remove-section":
			return nil
		case strings.HasPrefix(v, "-"):
		default:
			pos = append(pos, args[i])
		}
	}
	if len(pos) > 0 && !pos[0].unresolved {
		switch pos[0].value {
		case "set":
			pos = pos[1:]
		case "get", "list", "unset", "rename-section", "remove-section", "edit":
			return nil
		}
	}
	if len(pos) < 2 {
		return nil
	}
	if pos[0].unresolved {
		return []gitSetting{{keyUnread: true}}
	}
	return []gitSetting{{key: pos[0].value, val: pos[1], written: true}}
}

// judge reads one setting with gitCommandKeys.
func (c *gitCall) judge(s gitSetting) {
	if s.keyUnread {
		c.keyUnread = true
		return
	}
	if t, ok := gitExtText(s.val); ok {
		c.runs = append(c.runs, t)
	}
	sec, sub, name, ok := gitKeyParts(s.key)
	if !ok {
		return
	}
	if sec == "url" && (name == "insteadof" || name == "pushinsteadof") {
		// url.BASE.insteadOf=URL makes URL read as BASE.
		if t, ok := gitExtText(plainWord(sub)); ok {
			c.runs = append(c.runs, t)
		}
		return
	}
	for _, row := range gitCommandKeys {
		if !gitKeyMatches(row.pattern, sec, sub, name) {
			continue
		}
		if row.kind == gitValAlias {
			if text, ok := strings.CutPrefix(s.val.value, "!"); ok {
				c.aliasRuns = append(c.aliasRuns, shellRun{text: text, unread: s.val.unresolved, what: "a git alias", fresh: true, src: []shellToken{s.val}})
			} else if s.written && !s.val.unresolved && strings.TrimSpace(s.val.value) != "" {
				// The git command line a written alias names, read as
				// one. An alias given on the command line is read where
				// the call uses it (readGitCall).
				c.readings = append(c.readings, gitSplitCmdline(s.val.value))
			}
			return
		}
		c.value(s.key, row.kind, s.val)
		return
	}
}

// value reads the value v of a setting or variable of the given kind.
func (c *gitCall) value(what string, kind gitValueKind, v shellToken) {
	text, empty := v.value, !v.unresolved && strings.TrimSpace(v.value) == ""
	switch kind {
	case gitValDir:
		if !empty && (v.unresolved || v.value != "/dev/null") {
			c.dirs = append(c.dirs, what)
		}
		return
	case gitValHelper:
		switch {
		case empty || v.unresolved:
		case strings.HasPrefix(text, "!"):
			text = text[1:]
		case strings.HasPrefix(text, "/") || strings.HasPrefix(text, "~"):
		default:
			text = "git credential-" + text
		}
	case gitValBang:
		t, ok := strings.CutPrefix(text, "!")
		if !ok && !v.unresolved {
			return
		}
		text = t
	case gitValPath:
		if !v.unresolved && !strings.HasPrefix(text, "/") {
			return
		}
	}
	if empty {
		return
	}
	c.runs = append(c.runs, shellRun{text: text, unread: v.unresolved, what: "the git setting " + what, fresh: true, src: []shellToken{v}})
}

// envValue adds what the value v of the variable name of commandEnv runs.
// reads: the command is a program that reads the variable.
func (c *gitCall) envValue(name string, ev commandEnvVar, v shellToken, reads bool) {
	what := "the variable " + name
	if slices.Contains(ev.progs, "git") && !strings.HasPrefix(name, "LESS") && name != "BROWSER" {
		what = "the git setting " + name
	}
	run := func(text string) {
		if strings.TrimSpace(text) != "" || v.unresolved {
			c.runs = append(c.runs, shellRun{text: text, unread: v.unresolved, what: what, fresh: true, src: []shellToken{v}})
		}
	}
	text := v.value
	switch ev.read {
	case envDir:
		c.value(name, gitValDir, v)
	case envText:
		run(text)
	case envPipe:
		text = strings.TrimLeft(text, " \t")
		text = strings.TrimPrefix(text, "-")
		text = strings.TrimPrefix(strings.TrimPrefix(text, "|"), "|")
		run(text)
	case envList:
		run(text)
		if strings.Contains(text, ":") {
			for _, t := range strings.Split(text, ":") {
				if strings.TrimSpace(t) != "" {
					run(t)
				}
			}
		}
	case envShell:
		if !v.unresolved && shellInterpreters[filepath.Base(strings.TrimSpace(text))] {
			return
		}
		run(text)
	case envOpts:
		c.runs = append(c.runs, envOptRuns(ev.progs[0], name, v, reads)...)
	}
}

// envOptRuns returns what the options in the value v of the variable name
// run, read as the command line of prog, the program that reads them.
// make takes the letters of its one-letter options without a dash in
// the first word of MAKEFLAGS, and expands the value as a make text: a
// $(shell TEXT) in it runs. A word that starts with an expansion the guard
// cannot read, or an option the grammar does not know, leaves the options
// unread; that counts when the command is a program that reads them
// (reads).
func envOptRuns(prog, name string, v shellToken, reads bool) []shellRun {
	unread := []shellRun{{unread: true, what: "the variable " + name, fresh: true, src: []shellToken{v}}}
	m := v.marked
	if m == "" {
		m = v.value
	}
	words := []shellToken{plainWord(prog)}
	known := true
	for _, w := range gitSplitCmdline(m) {
		val := strings.ReplaceAll(w.value, wrapperMark, "")
		known = known && !strings.HasPrefix(w.value, wrapperMark)
		words = append(words, shellToken{kind: tokWord, value: val, raw: val, marked: w.value,
			unresolved: val != w.value})
	}
	var runs []shellRun
	if prog == "make" {
		texts, ok := makeCalls(m, 0)
		for _, text := range texts {
			runs = append(runs, shellRun{text: strings.ReplaceAll(text, wrapperMark, ""),
				unread: strings.Contains(text, wrapperMark), what: "the variable " + name, fresh: true, src: []shellToken{v}})
		}
		if !ok {
			runs = append(runs, unread...)
		}
		if len(words) > 1 {
			if w := words[1].value; !strings.HasPrefix(w, "-") && !strings.Contains(w, "=") {
				words[1].value = "-" + w
				words[1].marked = "-" + words[1].marked
			}
		}
	}
	spec, ok := envOptSpec(prog)
	if !ok {
		return runs
	}
	r, ok := readWrapper(spec, wordValues(words))
	if !ok || !known {
		if reads {
			runs = append(runs, unread...)
		}
		if !ok {
			return runs
		}
	}
	return append(runs, wrapperCallRuns(prog, r, words)...)
}

// gitTextRun is the text a subcommand option names.
func gitTextRun(t shellToken, what string) shellRun {
	return shellRun{text: t.value, unread: t.unresolved, what: what, fresh: true, src: []shellToken{t}}
}

// gitSettingWord reads KEY=VALUE, the word after git -c. KEY alone sets
// the value true.
func gitSettingWord(w shellToken) gitSetting {
	m := w.marked
	if m == "" {
		m = w.value
	}
	k, _, _ := strings.Cut(m, "=")
	if strings.ContainsRune(k, shellUnresolvedMark) {
		return gitSetting{keyUnread: true}
	}
	return gitSetting{key: k, val: gitWordAfter(w, len(k)+1)}
}

// gitWordAfter returns the part of the word w after its first n bytes,
// which hold no expansion: the value of --exec=CMD, -xCMD or KEY=VALUE.
func gitWordAfter(w shellToken, n int) shellToken {
	m := w.marked
	if m == "" {
		m = w.value
	}
	if n > len(m) {
		return shellToken{kind: tokWord}
	}
	if n > len(w.value) || !strings.HasPrefix(m, w.value[:n]) {
		return shellToken{kind: tokWord, unresolved: true}
	}
	rest := m[n:]
	value := strings.ReplaceAll(rest, string(rune(shellUnresolvedMark)), "")
	return shellToken{kind: tokWord, value: value, raw: value, marked: rest, unresolved: len(value) != len(rest)}
}

// gitKeyParts splits a setting name into its section, subsection and
// name. Section and name are lower-cased, as git compares them; the
// subsection is kept as written.
func gitKeyParts(key string) (sec, sub, name string, ok bool) {
	first := strings.IndexByte(key, '.')
	last := strings.LastIndexByte(key, '.')
	if first <= 0 || last == len(key)-1 {
		return "", "", "", false
	}
	sec, name = strings.ToLower(key[:first]), strings.ToLower(key[last+1:])
	if last > first {
		sub = key[first+1 : last]
	}
	return sec, sub, name, true
}

// gitKeyMatches reports whether a setting matches a gitCommandKeys pattern.
func gitKeyMatches(pattern, sec, sub, name string) bool {
	parts := strings.Split(pattern, ".")
	if parts[0] != sec {
		return false
	}
	pn := parts[len(parts)-1]
	if pn != "*" && pn != name {
		return false
	}
	if len(parts) == 2 {
		return sub == ""
	}
	return parts[1] == "?" || sub != ""
}

// gitSplitCmdline splits the value of an alias into words as git does
// (split_cmdline): at white space outside quotes, with '…' and "…" quoting
// and a backslash outside single quotes taking the next character.
func gitSplitCmdline(s string) []shellToken {
	var out []shellToken
	var cur strings.Builder
	in, quote := false, byte(0)
	flush := func() {
		if in {
			v := cur.String()
			out = append(out, plainWord(v))
		}
		cur.Reset()
		in = false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case quote == 0 && (ch == ' ' || ch == '\t' || ch == '\n'):
			flush()
		case quote == 0 && (ch == '\'' || ch == '"'):
			quote, in = ch, true
		case quote != 0 && ch == quote:
			quote = 0
		case ch == '\\' && quote != '\'' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			in = true
		default:
			cur.WriteByte(ch)
			in = true
		}
	}
	flush()
	return out
}

// shellRuns returns the command texts the call runs, for the readers that
// follow them (commandRuns, the publish scan); aliasRuns only when aliases,
// as the publish scan reads aliases itself (readGitPublish). A directory of
// hooks or programs, a setting name or an alias the guard cannot read are
// the guard's own findings (guardGitFindings): a text reader has no text to
// follow there.
func (c gitCall) shellRuns(aliases bool) []shellRun {
	if !aliases {
		return c.runs
	}
	return append(slices.Clip(c.runs), c.aliasRuns...)
}
