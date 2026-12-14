package engine

import (
	stdpath "path"
	"slices"
	"strings"
)

// Command wrappers: programs that run another program, a shell text or an
// interactive shell. One table holds each wrapper's option grammar, and one
// walker (readWrapper) reads a wrapper call with it. Every reader that peels
// wrappers (unwrapShellWrappers, and through it stripCommandPrefix and
// pubPeel) and every reader of the texts a command runs (wrapperRuns, used by
// the guard, the env egress check and the publish scan) reads the same
// grammar, so they agree on what runs.
//
// A wrapper runs one of:
//
//   - the command in its trailing words (sudo CMD, strace -f CMD, chroot DIR
//     CMD, poetry run CMD): the readers peel it;
//   - a shell text in an option (su -c TEXT, script -c TEXT, flock F -c
//     TEXT, nix-shell --run TEXT) or a command line (env -S TEXT);
//   - a shell that reads its commands from standard input, when no command
//     follows (sudo -s, sudo -i, su, script, chroot DIR, unshare, nsenter,
//     firejail): curl … | sudo -s runs the download.
//
// A wrapper that takes no trailing command (noCmd: su, script, nix-shell) is
// not peeled: its words are its own, and wrapperRuns reads what it runs.
// When an option of a wrapper is not in its grammar the walker reports it as
// unsure: the word it takes for the command may be the option's value.

// wrapperSpec is the option grammar of one wrapper.
type wrapperSpec struct {
	// flags are short options without a value; vals are short options
	// whose value is the rest of the word or the next word; optVals are
	// short options whose value, when there is one, is glued to the letter
	// (nsenter -m/proc/1/ns/mnt).
	flags, vals, optVals string
	// long holds the long options and the number of words each takes
	// after it (0 for a flag). A --name=value word holds its value.
	long map[string]int
	// longSelf: no long option takes a separate word (firejail
	// --private=DIR, valgrind --tool=NAME).
	longSelf bool
	// dash: a lone "-" is an option (env -).
	dash bool
	// flagText: text options that are a letter of a cluster, whose text
	// is the next word (tcsh -cf TEXT, -fc TEXT).
	flagText []string
	// operands is the number of words before the command (chroot DIR,
	// taskset MASK, flock FILE); optsAfter: options may follow them
	// (setarch ARCH -R CMD).
	operands  int
	optsAfter bool
	// assign: NAME=VALUE words before the command (env, sudo). numbers:
	// a number or a duration before the command (nice 10, nice -5).
	assign, numbers bool
	// sub: the wrapper runs a command only after one of these words
	// (poetry run, direnv exec, perf stat).
	sub []string
	// text: options whose value is a shell text; split: options whose
	// value is a command line (env -S); textArgs: the words after the
	// operands are a shell text (sg GROUP TEXT).
	text, split []string
	textArgs    bool
	// shell: with no command the wrapper starts a shell that reads
	// standard input; shellOpts do so for wrappers that otherwise do not
	// (sudo -s, sudo -i).
	shell     bool
	shellOpts []string
	// noCmd: the words after the options are the wrapper's own (su USER,
	// script FILE); cmdOpts turn the next words into a command again
	// (runuser -u USER CMD, nix develop -c CMD, gdb --args CMD).
	noCmd   bool
	cmdOpts []string
	// stopOpts: with one of these no command runs (taskset -p, command -v).
	stopOpts []string

	// argv: options whose value is a command in the words after them, up
	// to a word ";" (fd -x CMD ARGS ;). A value glued to the option is the
	// program alone (fd --exec=CMD).
	argv []string
	// optText: options whose value is a shell text only when it is glued
	// to the option (man --html=BROWSER, man -Hfirefox); alone they take
	// no word.
	optText []string
	// textCmd: with one of these options the words after the options are
	// a shell text, joined with spaces (entr -s TEXT, pnpm exec -c TEXT);
	// shellCmd: they always are (watchexec CMD…).
	textCmd  []string
	shellCmd bool
	// dashText: the words after "--" are a shell text, joined with spaces
	// (cargo watch -- CMD…).
	dashText bool
	// dashLong: an option word with one dash is a long option (go test
	// -exec, gdb -ex).
	dashLong bool
	// read: options whose value a reader reads for the shell texts it
	// runs (ssh -o ProxyCommand=TEXT, fzf --bind KEY:execute(TEXT), gdb
	// -ex 'shell TEXT', expect -c TCL, make --eval STATEMENT).
	read map[string]wrapperReader
	// own reads each of the wrapper's own words (make VAR=VALUE); rest
	// reads its own words from the first one on (tmux COMMAND [; COMMAND]).
	own  wrapperReader
	rest func(argv []string, j int) []wrapperText
	// prog: the first own word is a program text, read with prog (awk
	// PROGRAM, sed SCRIPT), unless an option of progOpts gave the program
	// (awk -f FILE, sed -e SCRIPT). argsAfter: the options end at the
	// first own word (awk PROGRAM FILE…, lua SCRIPT ARGS…).
	prog      wrapperReader
	progOpts  []string
	argsAfter bool
	// oldStyle: a first word without a dash is a cluster of option
	// letters, whose values are the next words in order (tar xIf PROG F).
	oldStyle bool
	// whole: rest reads the whole call, options included (pwsh, whose
	// parameters take any case and any unique prefix).
	whole bool
	// input: options whose program reads the files the command reads, on
	// its standard input or as its arguments (split --filter=CMD, sort
	// --compress-program=PROG, tar --to-command=CMD, rg --pre=CMD). A file
	// a download wrote reaches that program as its input.
	input []string
}

// wrapperReader reads the words of a value (one word, or the n words of a
// wrapperText) for the shell texts they run. The words hold
// shellUnresolvedMark at each expansion the guard cannot read. ok is false
// when the reader cannot tell all that runs; texts still holds what it
// found.
type wrapperReader func(marked []string) (texts []string, ok bool)

// sinkOpts are the options of spec that run something: a GNU long option
// abbreviated to a unique prefix of one of them (su --comm TEXT) is it.
func (spec wrapperSpec) sinkOpts() []string {
	opts := slices.Concat(spec.text, spec.split, spec.argv, spec.optText, spec.textCmd, spec.cmdOpts)
	for o := range spec.read {
		opts = append(opts, o)
	}
	return opts
}

// longName returns the long option that name stands for: name itself when
// the grammar knows it, else the one option that runs something that name
// is a prefix of (getopt_long accepts any unique prefix).
func (spec wrapperSpec) longName(name string) string {
	if _, ok := spec.long[name]; ok || len(name) < 4 {
		return name
	}
	sinks := spec.sinkOpts()
	if slices.Contains(sinks, name) || slices.Contains(spec.stopOpts, name) || slices.Contains(spec.shellOpts, name) {
		return name
	}
	found := ""
	for _, o := range sinks {
		if strings.HasPrefix(o, "--") && strings.HasPrefix(o, name) {
			if found != "" {
				return name
			}
			found = o
		}
	}
	if found == "" {
		return name
	}
	return found
}

func longs(spec string) map[string]int {
	m := map[string]int{}
	for _, f := range strings.Fields(spec) {
		name, n, _ := strings.Cut(f, ":")
		m["--"+name] = len(n)
	}
	return m
}

// wrapperSpecs is the wrapper table. A long option written name:1 takes one
// word, name:11 two.
var wrapperSpecs = map[string]wrapperSpec{
	"env": {flags: "0iv", vals: "uCaP", dash: true, assign: true, split: []string{"-S", "--split-string"},
		long: longs("ignore-environment null unset:1 chdir:1 argv0:1 debug default-signal ignore-signal block-signal list-signal-handling")},
	"sudo": {flags: "AbBEeHiKklnNPSsV", vals: "ugUpChrtTDR", assign: true,
		shellOpts: []string{"-s", "-i", "--shell", "--login"},
		stopOpts:  []string{"-e", "--edit", "-l", "--list", "-v", "--validate", "-K", "--remove-timestamp", "-V", "--version"},
		long: longs("user:1 group:1 other-user:1 prompt:1 close-from:1 host:1 role:1 type:1 command-timeout:1 chdir:1 chroot:1 " +
			"preserve-env login shell non-interactive background edit askpass stdin bell reset-timestamp remove-timestamp " +
			"list validate set-home preserve-groups version help")},
	"doas":      {flags: "Lns", vals: "uC", shellOpts: []string{"-s"}},
	"nice":      {vals: "n", numbers: true, long: longs("adjustment:1")},
	"ionice":    {flags: "tq", vals: "cnpPu", long: longs("class:1 classdata:1 pid:1 pgid:1 uid:1 ignore")},
	"nohup":     {},
	"coreutils": {},
	"setsid":    {flags: "cfw", long: longs("ctty fork wait")},
	"stdbuf":    {vals: "ioe", long: longs("input:1 output:1 error:1")},
	"timeout":   {flags: "v", vals: "sk", operands: 1, long: longs("signal:1 kill-after:1 preserve-status foreground verbose")},
	"chroot":    {operands: 1, shell: true, long: longs("userspec:1 groups:1 skip-chdir")},
	"command":   {flags: "pvV", stopOpts: []string{"-v", "-V"}},
	"exec":      {flags: "cl", vals: "a"},
	"builtin":   {},
	"xargs": {flags: "0prtx", vals: "InPsLdEaJR", optVals: "ile",
		long: longs("arg-file:1 delimiter:1 max-args:1 max-procs:1 max-chars:1 process-slot-var:1 " +
			"null no-run-if-empty interactive verbose exit open-tty show-limits replace max-lines eof")},
	// GNU time (/usr/bin/time): -o FILE, -f FORMAT.
	"time":         {flags: "pvaqV", vals: "of", long: longs("output:1 format:1 append portability verbose quiet")},
	"proxychains":  {flags: "q", vals: "f"},
	"proxychains4": {flags: "q", vals: "f"},

	// Tracers, schedulers, sandboxes and namespaces.
	// strace -o '|CMD' and -o '!CMD' pipe the trace into CMD.
	"strace": {flags: "AcCdDfFhikqrtTvVwxyYzZn", vals: "abeEIoOpPsSuUX",
		read: map[string]wrapperReader{"-o": straceOutputTexts, "--output": straceOutputTexts},
		long: longs("output:1 trace:1 signal:1 status:1 summary-columns:1 string-limit:1 user:1 env:1 attach:1 " +
			"follow-forks output-separately summary-only summary seccomp-bpf daemonize no-abbrev")},
	"ltrace": {flags: "bcCfhiLrStTV", vals: "aAeEFlnopsuwx"},
	"taskset": {flags: "acpV", operands: 1, stopOpts: []string{"-p", "--pid"},
		long: longs("all-tasks cpu-list pid")},
	"chrt": {flags: "abdfiormpRvV", vals: "TPD", operands: 1, stopOpts: []string{"-p", "--pid", "-m", "--max"},
		long: longs("batch deadline fifo idle other rr reset-on-fork verbose all-tasks pid max sched-runtime:1 sched-period:1 sched-deadline:1")},
	"nsenter": {flags: "aFZhVce", vals: "tSGNL", optVals: "muinpUCTrw", shell: true,
		long: longs("target:1 setuid:1 setgid:1 preserve-credentials all mount uts ipc net pid user cgroup time root wd " +
			"no-fork follow-context env keep-caps join-cgroup user-parent")},
	"setpriv": {flags: "dhV",
		long: longs("reuid:1 regid:1 ruid:1 euid:1 rgid:1 egid:1 groups:1 inh-caps:1 ambient-caps:1 bounding-set:1 securebits:1 " +
			"pdeathsig:1 selinux-label:1 apparmor-profile:1 landlock-access:1 landlock-rule:1 clear-groups keep-groups init-groups " +
			"reset-env nnp no-new-privs dump")},
	"bwrap": {long: longs("bind:11 ro-bind:11 dev-bind:11 bind-try:11 ro-bind-try:11 dev-bind-try:11 symlink:11 setenv:11 " +
		"file:11 bind-data:11 ro-bind-data:11 chmod:11 unsetenv:1 chdir:1 dev:1 proc:1 tmpfs:1 dir:1 mqueue:1 remount-ro:1 " +
		"uid:1 gid:1 hostname:1 seccomp:1 add-seccomp-fd:1 info-fd:1 json-status-fd:1 block-fd:1 userns-block-fd:1 sync-fd:1 " +
		"lock-file:1 cap-add:1 cap-drop:1 exec-label:1 file-label:1 perms:1 size:1 userns:1 userns2:1 pidns:1 argv0:1 args:1 " +
		"unshare-all share-net unshare-user unshare-user-try unshare-ipc unshare-pid unshare-net unshare-uts unshare-cgroup " +
		"unshare-cgroup-try die-with-parent as-pid-1 new-session clearenv disable-userns assert-userns-disabled")},
	"firejail": {flags: "c", longSelf: true, shell: true},
	"unshare": {flags: "rcfhV", vals: "RwSG", optVals: "muinpUCT", shell: true,
		long: longs("mount uts ipc net pid user cgroup time fork map-root-user map-current-user map-auto kill-child mount-proc " +
			"keep-caps propagation:1 setgroups:1 map-user:1 map-group:1 map-users:1 map-groups:1 root:1 wd:1 setuid:1 " +
			"setgid:1 monotonic:1 boottime:1 load-interp:1")},
	"systemd-run": {flags: "tPGqrdhV", vals: "puEHM", shellOpts: []string{"-S", "--shell"},
		long: longs("unit:1 property:1 description:1 slice:1 uid:1 gid:1 setenv:1 nice:1 working-directory:1 host:1 machine:1 " +
			"on-active:1 on-boot:1 on-startup:1 on-unit-active:1 on-unit-inactive:1 on-calendar:1 timer-property:1 " +
			"path-property:1 socket-property:1 service-type:1 capsule:1 user system scope pty pipe quiet wait collect " +
			"same-dir no-block no-ask-password remain-after-exit send-sighup expand-environment verbose")},
	"run0": {vals: "ugD", shell: true,
		long: longs("user:1 group:1 nice:1 chdir:1 setenv:1 property:1 unit:1 description:1 slice:1 machine:1 background:1 " +
			"pty pipe no-ask-password via-shell")},
	"pkexec":   {vals: "u", shell: true, long: longs("user:1 disable-internal-agent keep-cwd")},
	"fakeroot": {flags: "uhv", vals: "lisb", shell: true, long: longs("lib:1 faked:1 unknown-is-real")},
	"setarch": {flags: "v3BFILRSTXZhV", operands: 1, optsAfter: true, shell: true,
		long: longs("addr-no-randomize fdpic-funcptrs mmap-page-zero addr-compat-layout read-implies-exec 32bit " +
			"short-inode whole-seconds sticky-timeouts 3gb 4gb uname-2.6 verbose list")},
	"faketime": {flags: "mfh", operands: 1, long: longs("exclude-monotonic date-prog:1")},
	"flock": {flags: "sexunoFhV", vals: "wE", operands: 1, optsAfter: true, text: []string{"-c", "--command"},
		long: longs("shared exclusive unlock nonblock close no-fork verbose timeout:1 conflict-exit-code:1")},
	"sg":               {operands: 1, text: []string{"-c"}, textArgs: true},
	"prlimit":          {flags: "ov", vals: "p", longSelf: true, stopOpts: []string{"-p", "--pid"}},
	"cgexec":           {vals: "g", long: longs("sticky")},
	"setuidgid":        {operands: 1},
	"nocache":          {},
	"catchsegv":        {},
	"valgrind":         {flags: "qvhd", longSelf: true},
	"xvfb-run":         {flags: "alh", vals: "efnpsw", long: longs("auto-servernum error-file:1 auth-file:1 server-num:1 xauth-protocol:1 server-args:1 wait:1")},
	"dbus-run-session": {long: longs("config-file:1 dbus-daemon:1")},
	"unbuffer":         {flags: "p"},
	"torsocks":         {flags: "diq", vals: "uapP", shellOpts: []string{"--shell"}, long: longs("user:1 pass:1 address:1 port:1 isolate quiet debug shell")},
	"sshpass":          {flags: "ehvV", vals: "pfdP"},
	"caffeinate":       {flags: "dimsu", vals: "tw"},
	"numactl": {flags: "aHsSl", vals: "CNmpiPrw",
		long: longs("all interleave:1 preferred:1 membind:1 cpunodebind:1 physcpubind:1 localalloc show hardware cpubind:1 balancing")},

	// Project and environment runners.
	"poetry":     {flags: "qvVhn", vals: "CP", sub: []string{"run"}, long: longs("directory:1 project:1 quiet verbose no-interaction no-ansi ansi")},
	"pipenv":     {sub: []string{"run"}},
	"pdm":        {flags: "vsg", vals: "p", sub: []string{"run"}, long: longs("project:1 global site-packages verbose")},
	"hatch":      {sub: []string{"run"}},
	"rye":        {sub: []string{"run"}},
	"bundle":     {sub: []string{"exec"}},
	"direnv":     {sub: []string{"exec"}, operands: 1},
	"conda":      {vals: "np", sub: []string{"run"}, long: longs("name:1 prefix:1 cwd:1 live-stream no-capture-output debug-wrapper-scripts")},
	"mamba":      {vals: "np", sub: []string{"run"}, long: longs("name:1 prefix:1 cwd:1 live-stream no-capture-output")},
	"micromamba": {vals: "np", sub: []string{"run"}, long: longs("name:1 prefix:1 cwd:1 live-stream no-capture-output")},
	"uv": {flags: "qv", vals: "pC", sub: []string{"run"}, stopOpts: []string{"-m", "--module"},
		long: longs("with:1 with-editable:1 with-requirements:1 python:1 package:1 extra:1 group:1 env-file:1 directory:1 " +
			"project:1 index:1 isolated no-sync frozen locked no-project all-extras no-dev active no-config offline quiet verbose script")},
	"npx": {flags: "yq", vals: "p", text: []string{"-c", "--call"}, long: longs("package:1 yes no quiet")},
	"npm": {vals: "w", sub: []string{"exec", "x"}, text: []string{"-c", "--call"},
		long: longs("package:1 workspace:1 workspaces include-workspace-root allow-scripts:1 strict-allow-scripts " +
			"dangerously-allow-all-scripts yes no prefix:1 userconfig:1 registry:1 loglevel:1 silent quiet")},
	// pnpm exec CMD, pnpm dlx PKG; with -c the words are a shell text.
	"pnpm": {flags: "yrwvh", vals: "CF", sub: []string{"exec", "dlx"}, textCmd: []string{"-c", "--shell-mode"},
		long: longs("dir:1 filter:1 filter-prod:1 package:1 allow-build:1 changed-files-ignore-pattern:1 config:1 cpu:1 " +
			"env-file:1 http-proxy:1 https-proxy:1 libc:1 loglevel:1 no-proxy:1 npmrc-auth-file:1 os:1 registry:1 reporter:1 " +
			"state-dir:1 store-dir:1 test-pattern:1 userconfig:1 workspace-concurrency:1 workspace-packages:1 " +
			"aggregate-output color fail-if-no-match no-fail-if-no-match ignore-workspace include-workspace-root " +
			"no-include-workspace-root no-progress no-sort parallel recursive reverse sort stream use-stderr version " +
			"workspace-root yes help silent")},
	"yarn": {sub: []string{"exec", "dlx"}, vals: "p", long: longs("cwd:1 package:1 quiet")},
	// bunx [--bun] [-p PKG] CMD; bun x is bunx.
	"bunx": {vals: "p", long: longs("package:1 bun no-install verbose silent")},
	"bun":  {vals: "p", sub: []string{"x"}, long: longs("package:1 bun no-install verbose silent")},
	"perf": {flags: "agnqvBR", vals: "eopCcFtGjmu", sub: []string{"record", "stat", "trace"}, long: longs("event:1 output:1 pid:1 cpu:1 call-graph:1 all-cpus")},
	// screen [-dmS NAME] CMD. screen reads its option letters one by one
	// (-Logfile FILE is L, o, g, f, i, l and e FILE); -s sets the shell it
	// starts. -r, -x, -X, -Q and -v start nothing.
	"screen": {flags: "aAdDfgilLmnoOqUwx", vals: "cehpStT", split: []string{"-s"},
		stopOpts: []string{"-r", "-R", "-x", "-X", "-Q", "-v"}},
	// entr [-acdnprsxz] CMD; with -s CMD is a shell text.
	"entr": {flags: "acdnprxz", textCmd: []string{"-s"}},

	// Wrappers that take no trailing command: their words are their own.
	"su": {flags: "lmpfPh", vals: "sgGw", noCmd: true, shell: true, text: []string{"-c", "--command", "--session-command"},
		long: longs("login preserve-environment pty fast shell:1 group:1 supp-group:1 whitelist-environment:1")},
	"runuser": {flags: "lmpfPh", vals: "sgGwu", noCmd: true, shell: true, text: []string{"-c", "--command", "--session-command"},
		cmdOpts: []string{"-u", "--user"},
		long:    longs("login preserve-environment pty fast user:1 shell:1 group:1 supp-group:1 whitelist-environment:1")},
	"script": {flags: "aefqkhV", vals: "EBIOTom", optVals: "t", noCmd: true, shell: true, text: []string{"-c", "--command"},
		long: longs("append return flush force quiet timing log-in:1 log-out:1 log-io:1 log-timing:1 logging-format:1 output-limit:1 echo:1")},
	"nix-shell": {vals: "IAjp", noCmd: true, shell: true, text: []string{"--run", "--command"},
		long: longs("arg:11 argstr:11 attr:1 option:11 keep:1 pure impure packages expr")},
	"nix": {noCmd: true, shell: true, sub: []string{"develop", "shell"}, cmdOpts: []string{"-c", "--command"}},
	// gdb reads options with one dash or two (getopt_long_only); -ex runs
	// a gdb command, which may run a shell text (shell, !, pipe, make).
	"gdb": {noCmd: true, shell: true, dashLong: true, cmdOpts: []string{"--args", "--no-escape-args"},
		read: map[string]wrapperReader{"--ex": gdbCommandTexts, "--eval-command": gdbCommandTexts,
			"--iex": gdbCommandTexts, "--init-eval-command": gdbCommandTexts},
		long: longs("core:1 c:1 exec:1 e:1 pid:1 p:1 directory:1 d:1 se:1 symbols:1 s:1 command:1 x:1 init-command:1 ix:1 " +
			"interpreter:1 i:1 tty:1 t:1 cd:1 data-directory:1 D:1 b:1 l:1 readnow readnever write nh nx n fullname f " +
			"w nw tui q quiet silent batch batch-silent return-child-result configuration help version")},
	"at":    {flags: "mMqvlr", noCmd: true, shell: true, vals: "fqtK", stopOpts: []string{"-f", "-l", "-d", "-r", "-c"}},
	"batch": {flags: "mMv", noCmd: true, shell: true, vals: "fq", stopOpts: []string{"-f"}},

	// Programs with an option that runs a command or a shell text.
	// fd -x CMD ARGS ; runs CMD for each match; -x may repeat.
	"fd": {noCmd: true, flags: "HIuisgFalLp01qh", vals: "dEteSocjC", argv: []string{"-x", "--exec", "-X", "--exec-batch"},
		long: longs("and:1 base-directory:1 batch-size:1 changed-before:1 changed-within:1 color:1 exact-depth:1 exclude:1 " +
			"extension:1 format:1 ignore-contain:1 ignore-file:1 max-depth:1 max-results:1 min-depth:1 owner:1 " +
			"path-separator:1 search-path:1 size:1 threads:1 type:1")},
	// tmux [-2CDhlNuvV] [-c TEXT] [-f FILE] [-L NAME] [-S PATH] [-T FEATURES]
	// COMMAND [; COMMAND]: new-session, run-shell, if-shell and others
	// run shell texts, and send-keys types them (shell_wrapper_langs.go).
	"tmux": {noCmd: true, flags: "2CDhlNuvV", vals: "fLST", text: []string{"-c"}, rest: tmuxRest},
	// ssh -o ProxyCommand=TEXT, LocalCommand, KnownHostsCommand; scp and
	// sftp -S PROGRAM, sftp -D SERVER.
	"ssh": {noCmd: true, flags: "46AaCfGgKkMNnqsTtVvXxYy", vals: "BbcDEeFIiJLlmOpPQRSWw",
		read: map[string]wrapperReader{"-o": sshOptionTexts}, rest: sshRest},
	"scp": {noCmd: true, flags: "346ABCOpqRrTv", vals: "cDFiJlPX", text: []string{"-S"},
		read: map[string]wrapperReader{"-o": sshOptionTexts}},
	"sftp": {noCmd: true, flags: "46AaCfNpqrv", vals: "BbcFiJlPRslX", text: []string{"-S"}, split: []string{"-D"},
		read: map[string]wrapperReader{"-o": sshOptionTexts}},
	// rsync -e/--rsh COMMAND (rsync splits it into words), --rsync-path
	// TEXT (run by the remote shell).
	"rsync": {noCmd: true, vals: "BTfM", split: []string{"-e", "--rsh"}, text: []string{"--rsync-path"},
		long: longs("address:1 backup-dir:1 block-size:1 bwlimit:1 checksum-choice:1 checksum-seed:1 chmod:1 chown:1 " +
			"compare-dest:1 compress-choice:1 compress-level:1 compress-threads:1 confine-root:1 contimeout:1 copy-as:1 " +
			"copy-dest:1 debug:1 early-input:1 exclude:1 exclude-from:1 files-from:1 filter:1 groupmap:1 iconv:1 include:1 " +
			"include-from:1 info:1 link-dest:1 log-file:1 log-file-format:1 max-alloc:1 max-delete:1 max-size:1 min-size:1 " +
			"modify-window:1 nice:1 only-write-batch:1 outbuf:1 out-format:1 partial-dir:1 password-file:1 port:1 protocol:1 " +
			"read-batch:1 remote-option:1 skip-compress:1 sockopts:1 stderr:1 stop-after:1 stop-at:1 suffix:1 temp-dir:1 " +
			"timeout:1 usermap:1 write-batch:1")},
	// man -P PAGER and --html=BROWSER run a shell text.
	"man": {noCmd: true, vals: "CRLmMSsePrEp", optVals: "TX", text: []string{"-P", "--pager"}, optText: []string{"-H", "--html"},
		long: longs("config-file:1 locale:1 systems:1 sections:1 extension:1 encoding:1 manpath:1 prompt:1 preprocessor:1 recode:1")},
	// expect -c TCL: spawn, exec, system and open "|…" run commands.
	"expect": {noCmd: true, flags: "dinN", vals: "fbD", read: map[string]wrapperReader{"-c": tclScriptTexts}},
	// make VAR=VALUE and --eval STATEMENT: $(shell TEXT), VAR != TEXT,
	// SHELL and .SHELLFLAGS run (make runs the recipes with SHELL).
	"make": {noCmd: true, flags: "bBdehikLnpqrRsStvw", vals: "CfIoW", optVals: "jlO",
		read: map[string]wrapperReader{"-E": makeEvalTexts, "--eval": makeEvalTexts}, own: makeWordTexts,
		long: longs("directory:1 file:1 makefile:1 include-dir:1 old-file:1 assume-old:1 what-if:1 new-file:1 assume-new:1")},
	// fzf --preview TEXT, --bind KEY:execute(TEXT) and other actions,
	// --with-shell COMMAND, --info-command TEXT.
	"fzf": {noCmd: true, text: []string{"--preview", "--info-command"}, split: []string{"--with-shell"},
		read: map[string]wrapperReader{"--bind": fzfBindTexts}},
	// nodemon [-x EXEC] [SCRIPT] [ARGS]: runs sh -c "EXEC SCRIPT ARGS".
	"nodemon": {noCmd: true, flags: "CILqVvh", vals: "wideP", text: []string{"-x", "--exec"}, rest: nodemonRest,
		long: longs("config:1 watch:1 ignore:1 delay:1 ext:1 signal:1 cwd:1 polling-interval:1")},
	// cargo watch -x CARGO-ARGS, -s TEXT, -- CMD….
	"cargo": {noCmd: true, sub: []string{"watch"}, flags: "cqhNV", vals: "wiCdBEL", dashText: true,
		read: map[string]wrapperReader{"-x": cargoExecTexts, "--exec": cargoExecTexts},
		text: []string{"-s", "--shell"}, split: []string{"--use-shell"},
		long: longs("watch:1 ignore:1 workdir:1 delay:1 features:1 env-file:1 env:1 why postpone poll clear quiet " +
			"no-restart no-vcs-ignores no-dot-ignores skip-local-deps")},
	// watchexec [OPTIONS] [--] CMD…: runs CMD with a shell.
	"watchexec": {noCmd: true, shellCmd: true, flags: "cnNprq", vals: "wWFosdEefij",
		long: longs("watch:1 watch-non-recursive:1 watch-file:1 on-busy-update:1 signal:1 debounce:1 env:1 exts:1 filter:1 " +
			"ignore:1 filter-file:1 ignore-file:1 shell:1 stop-signal:1 stop-timeout:1 delay-run:1 poll:1 project-origin:1 " +
			"workdir:1 emit-events-to:1 fs-events:1 filter-prog:1 log-file:1 color:1 wrap-process:1")},
	// go test -exec PROG, go build -toolexec 'CMD ARGS', go vet -vettool PROG.
	"go": {noCmd: true, dashLong: true, sub: []string{"build", "install", "run", "test", "vet", "list"},
		split: []string{"--exec", "--toolexec", "--vettool"},
		long: longs("C:1 o:1 p:1 tags:1 ldflags:1 gcflags:1 asmflags:1 gccgoflags:1 mod:1 modfile:1 overlay:1 pgo:1 " +
			"pkgdir:1 compiler:1 buildmode:1 buildvcs:1 coverpkg:1 covermode:1 coverprofile:1 run:1 skip:1 bench:1 " +
			"benchtime:1 count:1 cpu:1 parallel:1 timeout:1 shuffle:1 fuzz:1 fuzztime:1 fuzzminimizetime:1 list:1 " +
			"outputdir:1 cpuprofile:1 memprofile:1 blockprofile:1 mutexprofile:1 trace:1 f:1 json v x n a race msan asan " +
			"cover work trimpath linkshared failfast short benchmem i c e m u")},

	// Programs whose program text or option values run commands. tar
	// -I/--use-compress-program, --to-command, -F/--info-script,
	// --new-volume-script and --rmt-command run a shell text,
	// --rsh-command a command line, --checkpoint-action=exec=CMD a shell
	// text; tar cIf PROG A.TAR takes the values in order.
	"tar": {noCmd: true, oldStyle: true, flags: "AcdrtuxaBGhijJklmMnoOpPRsSUvwWzZ", vals: "bCfgHKLNTVX",
		text: []string{"-I", "--use-compress-program", "--to-command", "-F", "--info-script", "--new-volume-script",
			"--rmt-command"},
		split: []string{"--rsh-command"},
		input: []string{"-I", "--use-compress-program", "--to-command"},
		read:  map[string]wrapperReader{"--checkpoint-action": tarCheckpointTexts},
		long: longs("file:1 directory:1 exclude:1 exclude-from:1 files-from:1 transform:1 xform:1 owner:1 group:1 " +
			"mode:1 mtime:1 newer:1 newer-mtime:1 after-date:1 label:1 format:1 blocking-factor:1 record-size:1 " +
			"tape-length:1 starting-file:1 index-file:1 listed-incremental:1 volno-file:1 quoting-style:1 " +
			"quote-chars:1 no-quote-chars:1 exclude-tag:1 exclude-tag-all:1 exclude-tag-under:1 exclude-ignore:1 " +
			"exclude-ignore-recursive:1 strip-components:1 owner-map:1 group-map:1 pax-option:1 sparse-version:1 " +
			"add-file:1")},
	// zip -TT/--unzip-command CMD tests the archive with CMD.
	"zip": {noCmd: true, flags: "0123456789AcdDeEfFgjJklLmoqrRSTuvwXyz@$", vals: "bnPtxiZO",
		text: []string{"-TT", "--unzip-command"}},
	// bsdtar --use-compress-program PROG. Its -I is a file list (-T), not
	// a program.
	"bsdtar": {noCmd: true, oldStyle: true, flags: "acrtuxBJjkLlmnOPpqUvwZzHhS", vals: "bCfsTXI",
		text: []string{"--use-compress-program"}, input: []string{"--use-compress-program"},
		long: longs("cd:1 directory:1 exclude:1 exclude-from:1 file:1 files-from:1 format:1 gid:1 gname:1 group:1 " +
			"include:1 mode:1 mtime:1 newer:1 newer-mtime:1 newer-than:1 newer-mtime-than:1 older:1 older-mtime:1 " +
			"older-than:1 older-mtime-than:1 options:1 passphrase:1 strip-components:1 uid:1 uname:1 owner:1 block-size:1")},
	// cpio --rsh-command COMMAND reaches a remote archive.
	"cpio": {noCmd: true, flags: "ioptBcvVbfnrsSAl0aLdmu", vals: "CDHRWFMIEO", split: []string{"--rsh-command"},
		long: longs("block-size:1 io-size:1 directory:1 format:1 owner:1 warning:1 file:1 message:1 pattern-file:1")},
	// split --filter=COMMAND writes each piece to a shell COMMAND.
	"split": {noCmd: true, flags: "dxeu0123456789", vals: "abClnt", text: []string{"--filter"}, input: []string{"--filter"},
		long: longs("suffix-length:1 additional-suffix:1 bytes:1 line-bytes:1 lines:1 number:1 separator:1 " +
			"numeric-suffixes hex-suffixes elide-empty-files unbuffered verbose help version")},
	// sort --compress-program=PROG runs PROG on the data it sorts.
	"sort": {noCmd: true, flags: "bdfgiMhnRrVcCmsuz", vals: "koStT",
		text: []string{"--compress-program"}, input: []string{"--compress-program"},
		long: longs("random-source:1 sort:1 batch-size:1 files0-from:1 key:1 output:1 buffer-size:1 field-separator:1 " +
			"temporary-directory:1 parallel:1 ignore-leading-blanks dictionary-order ignore-case general-numeric-sort " +
			"ignore-nonprinting month-sort human-numeric-sort numeric-sort random-sort reverse version-sort check debug " +
			"merge stable unique zero-terminated help version")},
	// sdiff and diff3 --diff-program=PROGRAM compare the files with PROGRAM.
	"sdiff": {noCmd: true, flags: "iEZbWBaltdsHv", vals: "oIw", text: []string{"--diff-program"},
		input: []string{"--diff-program"},
		long:  longs("output:1 ignore-matching-lines:1 width:1 tabsize:1")},
	"diff3": {noCmd: true, flags: "AeE3xXimaTv", vals: "L", text: []string{"--diff-program"},
		input: []string{"--diff-program"}, long: longs("label:1")},
	// rg --pre=COMMAND runs COMMAND PATH for each file it searches;
	// --hostname-bin=COMMAND runs COMMAND for the host name.
	"rg": {noCmd: true, flags: "zsFivxUPSawLubhnNo0pqHIclV", vals: "efEmjgGdtTABCMr",
		text: []string{"--pre", "--hostname-bin"}, input: []string{"--pre"},
		long: longs("regexp:1 file:1 encoding:1 max-count:1 threads:1 glob:1 glob-not:1 max-depth:1 type:1 type-not:1 " +
			"after-context:1 before-context:1 context:1 max-columns:1 replace:1 pre-glob:1 dfa-size-limit:1 engine:1 " +
			"max-bytes:1 regex-size-limit:1 iglob:1 ignore-file:1 max-filesize:1 type-add:1 type-clear:1 color:1 " +
			"colors:1 context-separator:1 field-context-separator:1 field-match-separator:1 hyperlink-format:1 " +
			"path-separator:1 sort:1 sortr:1 generate:1")},
	// bat --pager COMMAND.
	"bat": {noCmd: true, flags: "ApdSnbfsLuEhV", vals: "lHmr", text: []string{"--pager"},
		long: longs("nonprintable-notation:1 binary:1 language:1 fallback-syntax:1 highlight-line:1 file-name:1 " +
			"diff-context:1 tabs:1 wrap:1 terminal-width:1 color:1 italic-text:1 decorations:1 paging:1 map-syntax:1 " +
			"ignored-suffix:1 theme:1 theme-light:1 theme-dark:1 squeeze-limit:1 strip-ansi:1 sanitize:1 style:1 " +
			"line-range:1 completion:1")},
	// gpg --photo-viewer TEXT shows a key's photo with a command line.
	"gpg": {noCmd: true, flags: "sbecdkKvqnia", vals: "oru", text: []string{"--photo-viewer"},
		long: longs("output:1 recipient:1 local-user:1 homedir:1 keyring:1 secret-keyring:1 default-key:1 " +
			"keyserver:1 trust-model:1 passphrase:1 passphrase-file:1 passphrase-fd:1 status-fd:1 logger-fd:1 " +
			"command-fd:1 recv-keys:1 encrypt-to:1 hidden-recipient:1 cipher-algo:1 digest-algo:1 compress-algo:1")},
	// sqlite3 -cmd COMMAND and the SQL and dot-commands after the database:
	// .shell and .system run a shell text; .once, .output, .import and .read
	// with a FILE that starts with "|" run a command.
	"sqlite3": {noCmd: true, dashLong: true, read: map[string]wrapperReader{"--cmd": sqliteTexts}, own: sqliteTexts,
		long: longs("A:1 append ascii bail batch box cmdline-edit:1 column csv deserialize echo escape:1 init:1 header " +
			"noheader help html ifexists interactive json line list lookaside:11 markdown maxsize:1 memtrace mmap:1 " +
			"newline:1 nofollow noinit nonce:1 no-rowid-in-view nullvalue:1 pagecache:11 pcachetrace quote readonly " +
			"safe screenwidth:1 separator:1 stats table tabs unsafe-testing version vfs:1 vfstrace zip")},
	// awk PROGRAM and gawk -e/--source TEXT: system(), print | CMD, CMD |
	// getline run commands (shell_wrapper_langs.go). awk -f FILE reads the
	// program from a file, as sh FILE does.
	"awk": awkSpec,
	// sed SCRIPT, sed -e SCRIPT: e COMMAND runs COMMAND, s///e and a bare e
	// run the pattern space.
	"sed": {noCmd: true, flags: "nrsuzE", vals: "fl", optVals: "i", prog: sedTexts,
		progOpts: []string{"-e", "-f", "--expression", "--file"},
		read:     map[string]wrapperReader{"-e": sedTexts, "--expression": sedTexts},
		long: longs("file:1 line-length:1 in-place quiet silent debug posix sandbox follow-symlinks null-data " +
			"zero-terminated separate unbuffered regexp-extended binary help version")},
	// vim -c CMD, --cmd CMD, +CMD run Ex commands; vi, nvim, ex and the
	// other names of vim take the same words.
	"vim": vimSpec,
	// less +CMD runs less commands at the start: +!CMD runs CMD.
	"less": {noCmd: true, flags: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#~+", longSelf: true,
		own: lessPlusTexts},
	// emacs --eval FORM runs Lisp; emacs reads options with one dash or two.
	"emacs": {noCmd: true, dashLong: true, read: map[string]wrapperReader{"--eval": lispTexts, "--execute": lispTexts},
		long: longs("batch script:1 x:1 l:1 load:1 f:1 funcall:1 L:1 directory:1 chdir:1 insert:1 kill q Q " +
			"no-init-file no-site-file no-site-lisp no-splash nsl nw no-window-system quick debug-init " +
			"init-directory:1 user:1 u:1 t:1 terminal:1 d:1 display:1 bg:1 fg:1 name:1 title:1 T:1 font:1 fn:1 " +
			"geometry:1 g:1 bd:1 bw:1 cr:1 ms:1 ib:1 lsp:1 xrm:1 fs fh fw mm iconic reverse-video r rv " +
			"parent-id:1 no-desktop no-x-resources no-loadup no-build-details module-assertions daemon " +
			"bg-daemon fg-daemon dump-file:1 seccomp:1 smid:1 help version file:1 find-file:1 visit:1 " +
			"basic-display D color")},
	// lua -e CODE: os.execute and io.popen run commands; lua SCRIPT ARGS…
	// runs a file.
	"lua":    {noCmd: true, argsAfter: true, flags: "ivEW", vals: "l", read: map[string]wrapperReader{"-e": luaTexts}},
	"luajit": {noCmd: true, argsAfter: true, flags: "ivEWb", vals: "lj", optVals: "O", read: map[string]wrapperReader{"-e": luaTexts}},
	// guile -c FORM: system, system*, open-pipe and others run commands.
	"guile": {noCmd: true, argsAfter: true, flags: "qhv", vals: "sLCxle", read: map[string]wrapperReader{"-c": lispTexts},
		long: longs("debug no-debug listen auto-compile fresh-auto-compile no-auto-compile language:1 help version " +
			"use-srfi:1 r6rs r7rs")},
	// socat ADDRESS ADDRESS: EXEC:CMD, SYSTEM:TEXT and SHELL:TEXT run a command.
	"socat": {noCmd: true, flags: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", own: socatAddrTexts},
	// parallel COMMAND ::: ARGS runs COMMAND with a shell; parallel ::: CMD…
	// runs each argument (its value options come from parallelValueOpts).
	"parallel": {noCmd: true, rest: parallelRest},
	// xdotool … exec COMMAND… runs COMMAND.
	"xdotool": {noCmd: true, rest: xdotoolRest},
	// ssh-agent [-c|-s] [-Dd] [-a SOCKET] [-E HASH] [-O OPT] [-P PROVIDERS]
	// [-t LIFE] CMD runs CMD; -k kills the agent.
	"ssh-agent": {flags: "csdDTU", vals: "aAEOPt", stopOpts: []string{"-k", "-u", "-V"}},
	// xonsh -c TEXT runs shell commands and Python.
	"xonsh": {noCmd: true, argsAfter: true, flags: "hVil", vals: "D", read: map[string]wrapperReader{"-c": xonshTexts},
		long: longs("rc:1 no-rc no-script-cache cache-everything shell-type:1 timings login interactive help version")},
	// pwsh -Command TEXT, -EncodedCommand B64; powershell TEXT.
	"pwsh":       {noCmd: true, whole: true, rest: pwshRest},
	"powershell": {noCmd: true, whole: true, rest: powershellRest},
	// The Windows programs that start a command (shell_wrapper_wincmd.go):
	// cmd /c TEXT, start [/wait] CMD…, wsl [-e] CMD…, mintty [-e] CMD…
	// winpty [-Xplain] CMD… runs CMD as given. cmd and wsl with no command
	// start a shell that reads standard input (echo TEXT | wsl): their
	// readers return a wrapperText with stdin set.
	"cmd":    {noCmd: true, whole: true, rest: cmdRest},
	"start":  {noCmd: true, whole: true, rest: startRest},
	"wsl":    {noCmd: true, whole: true, rest: wslRest},
	"mintty": {noCmd: true, whole: true, rest: minttyRest},
	"winpty": {flags: "h", optVals: "X", long: longs("mouse showkey version help"),
		stopOpts: []string{"--showkey", "--version", "-h", "--help"}},
	// tcsh -c TEXT, csh -c TEXT; with no text and no script, the commands
	// come from standard input.
	"tcsh": {noCmd: true, shell: true, flags: "bdefFilmnqstvVxX", optVals: "D", text: []string{"-c"}, flagText: []string{"-c"}},
	"csh":  {noCmd: true, shell: true, flags: "bdefFilmnqstvVxX", optVals: "D", text: []string{"-c"}, flagText: []string{"-c"}},
}

// awkSpec is the grammar of awk, gawk, mawk and nawk: options end at the
// program (awk PROGRAM FILE…).
var awkSpec = wrapperSpec{noCmd: true, argsAfter: true, flags: "bcCghIkMNnOPrsStVY", vals: "fvFEilW", optVals: "dDLop",
	prog: awkTexts, progOpts: []string{"-f", "--file", "-e", "--source", "-E", "--exec"},
	read: map[string]wrapperReader{"-e": awkTexts, "--source": awkTexts},
	long: longs("file:1 assign:1 field-separator:1 exec:1 include:1 load:1 characters-as-bytes traditional copyright " +
		"dump-variables gen-pot help lint non-decimal-data no-optimize optimize posix re-interval sandbox " +
		"use-lc-numeric version bignum csv pretty-print profile debug")}

// vimSpec is the grammar of vim and the programs that share its words.
// -s, -S, -q and -r take a value only sometimes: they are read as flags, so
// that the word after them is still read.
var vimSpec = wrapperSpec{noCmd: true, flags: "vbeEsdyRZmMlCNDnrLAHxgfXYqS", vals: "TuiwWt", optVals: "oOpV",
	read: map[string]wrapperReader{"-c": vimExTexts, "--cmd": vimExTexts, "--remote-expr": vimExprTexts,
		"--remote-send": unreadTexts},
	own: vimPlusTexts,
	long: longs("servername:1 startuptime:1 log:1 listen:1 server:1 socketid:1 windowid:1 remote remote-silent " +
		"remote-wait remote-wait-silent remote-tab remote-tab-wait remote-tab-silent remote-tab-wait-silent " +
		"remote-ui serverlist not-a-term ttyfail stdio-channel noplugin clean help version headless embed " +
		"api-info nofork literal echo-wid")}

func init() {
	for _, n := range []string{"gawk", "mawk", "nawk"} {
		wrapperSpecs[n] = awkSpec
	}
	for _, n := range []string{"vi", "nvim", "ex", "view", "vimdiff", "gvim", "gview", "rvim", "rview", "evim",
		"eview", "vimx", "nvi"} {
		wrapperSpecs[n] = vimSpec
	}
	for _, n := range []string{"lua5.1", "lua5.2", "lua5.3", "lua5.4", "lua51", "lua52", "lua53", "lua54"} {
		wrapperSpecs[n] = wrapperSpecs["lua"]
	}
	for _, n := range []string{"guile3.0", "guile2.2", "guile3"} {
		wrapperSpecs[n] = wrapperSpecs["guile"]
	}
	// GNU coreutils and diffutils under their Homebrew names on macOS.
	for _, n := range []string{"sort", "split", "sdiff", "diff3"} {
		wrapperSpecs["g"+n] = wrapperSpecs[n]
	}
	wrapperSpecs["gpg2"] = wrapperSpecs["gpg"]
	p := wrapperSpecs["parallel"]
	p.long = map[string]int{}
	for o := range parallelValueOpts {
		if strings.HasPrefix(o, "--") {
			p.long[o] = 1
		} else if len(o) == 2 {
			p.vals += o[1:]
		}
	}
	// Perl code parallel runs: --rpl 'TAG EXPR', --filter, --bin, --shard and
	// --group-by expressions, and {=EXPR=} in --tagstring and --results.
	p.read = map[string]wrapperReader{"--rpl": parallelRplTexts, "--filter": perlTexts, "--bin": perlTexts,
		"--shard": perlTexts, "--group-by": perlTexts, "--tagstring": parallelExprTexts,
		"--tag-string": parallelExprTexts, "--results": parallelExprTexts, "--res": parallelExprTexts,
		"--parens": parallelParensTexts}
	wrapperSpecs["parallel"] = p
}

// wrapperText is a text a wrapper runs: argv[i] from byte off on. With n
// > 0 it is the command in argv[i:i+n], each word quoted, or with space
// the words joined with spaces. With read it is what the reader finds in
// argv[i] from byte off on. opt names the option, for a reason.
type wrapperText struct {
	i, off int
	split  bool
	n      int
	space  bool
	read   wrapperReader
	opt    string
	// input: the program the text names reads the files the command
	// reads (wrapperSpec.input).
	input bool
	// stdin: no text; the program reads commands from standard input
	// (cmd with no /c, cmd /k after its text, pwsh -Command -).
	stdin bool
}

// envOptSpec returns the option grammar of prog, for the options a
// variable gives it (commandEnv). It is set in init: wrapperSpecs refers to
// readers that read git calls, which read commandEnv.
var envOptSpec func(prog string) (wrapperSpec, bool)

func init() {
	envOptSpec = func(prog string) (wrapperSpec, bool) {
		spec, ok := wrapperSpecs[prog]
		return spec, ok
	}
}

// wrapperRead is what readWrapper finds in one wrapper call.
type wrapperRead struct {
	// n is the index of the command, or len(argv) when there is none.
	n   int
	cmd bool
	// texts are the shell texts and command lines the wrapper runs.
	texts []wrapperText
	// shell: no command and no text follow, and the wrapper starts a
	// shell that reads standard input.
	shell bool
	// unsure: an option the grammar does not know.
	unsure bool
}

// readWrapper reads the wrapper call argv (argv[0] is the wrapper) with its
// grammar. ok is false when the call runs nothing the wrapper table
// describes: a sub-command wrapper without its word (poetry install).
func readWrapper(spec wrapperSpec, argv []string) (r wrapperRead, ok bool) {
	j := 1
	var st wrapperOptState
	if spec.sub != nil {
		for j < len(argv) && len(argv[j]) > 1 && (argv[j][0] == '-' || argv[j][0] == '+') {
			if argv[j][0] == '+' {
				j++ // cargo +nightly watch: the toolchain
				continue
			}
			// Global options before the sub-command word (poetry -C DIR run).
			n, _ := readWrapperOpt(spec, argv, j, &r, &st)
			j += n
		}
		if j >= len(argv) || !slices.Contains(spec.sub, argv[j]) {
			return wrapperRead{}, false
		}
		j++
	}
	if spec.whole {
		// The reader marks a shell that reads standard input itself
		// (wrapperText.stdin: cmd with no /c, wsl with no command).
		r.texts = spec.rest(argv, j)
		r.n = len(argv)
		return r, true
	}
	if spec.oldStyle && j == 1 && j < len(argv) && isOldStyleCluster(argv[j]) {
		j = readOldStyle(spec, argv, &r, &st)
	}
	operands := spec.operands
	endOpts, cmdMode := false, false
	for j < len(argv) {
		a := argv[j]
		optsOK := !endOpts && (operands == spec.operands || spec.optsAfter || spec.noCmd && !cmdMode)
		switch {
		case optsOK && a == "--" && spec.dashText:
			// cargo watch -- CMD…: the words are a shell text.
			if j+1 < len(argv) {
				r.texts = append(r.texts, wrapperText{i: j + 1, n: len(argv) - j - 1, space: true, opt: "--"})
			}
			j = len(argv)
		case optsOK && a == "--":
			endOpts = true
			j++
		case optsOK && a == "-" && spec.dash:
			j++
		case optsOK && spec.numbers && len(a) > 1 && a[0] == '-' && isDurationOrNumber(a[1:]):
			j++ // nice -5
		case optsOK && len(a) > 1 && a[0] == '-':
			n, cmd := readWrapperOpt(spec, argv, j, &r, &st)
			cmdMode = cmdMode || cmd
			j += n
		case operands > 0:
			operands--
			j++
		case spec.assign && strings.IndexByte(a, '=') > 0:
			j++ // env FOO=1, sudo FOO=1
		case spec.numbers && isDurationOrNumber(a):
			j++
		case spec.textArgs:
			r.texts = append(r.texts, wrapperText{i: j})
			j++
		case !st.stop && !cmdMode && (spec.shellCmd || st.textCmd != ""):
			// entr -s TEXT, watchexec CMD…: the words are a shell text.
			r.texts = append(r.texts, wrapperText{i: j, n: len(argv) - j, space: true, opt: st.textCmd})
			r.n = len(argv)
			return r, true
		case spec.noCmd && !cmdMode && spec.prog != nil && !st.prog:
			// awk PROGRAM, sed SCRIPT: the first own word is the program.
			r.texts = append(r.texts, wrapperText{i: j, read: spec.prog, opt: "program"})
			st.prog = true
			endOpts = endOpts || spec.argsAfter
			j++
		case spec.noCmd && !cmdMode && spec.rest != nil:
			r.texts = append(r.texts, spec.rest(argv, j)...)
			j = len(argv)
		case spec.noCmd && !cmdMode:
			if spec.own != nil {
				r.texts = append(r.texts, wrapperText{i: j, read: spec.own, opt: "argument"})
			}
			endOpts = endOpts || spec.argsAfter
			j++ // the wrapper's own word (su USER, script FILE)
		default:
			if st.stop {
				return wrapperRead{n: len(argv)}, true
			}
			r.n, r.cmd = j, true
			return r, true
		}
	}
	r.n = len(argv)
	r.shell = !st.stop && len(r.texts) == 0 && (spec.shell || st.shell)
	return r, true
}

// wrapperOptState is what the options of one wrapper call set: stop and
// shell by stopOpts and shellOpts, textCmd by textCmd.
type wrapperOptState struct {
	stop, shell, prog bool
	textCmd           string
}

// readWrapperOpt reads the option word argv[j] and returns the number of
// words it takes, and whether it turns the next words into a command
// (cmdOpts). Texts go to r; st records stopOpts, shellOpts and textCmd.
func readWrapperOpt(spec wrapperSpec, argv []string, j int, r *wrapperRead, st *wrapperOptState) (int, bool) {
	a := argv[j]
	mark := func(opt string) bool {
		st.stop = st.stop || slices.Contains(spec.stopOpts, opt)
		st.shell = st.shell || slices.Contains(spec.shellOpts, opt)
		st.prog = st.prog || slices.Contains(spec.progOpts, opt)
		if slices.Contains(spec.textCmd, opt) {
			st.textCmd = opt
		}
		return slices.Contains(spec.cmdOpts, opt)
	}
	// value reads the value of the option opt that takes one: glued to it
	// from byte off on, or the next word. It returns the number of words
	// the option takes, and false when opt runs nothing.
	value := func(opt string, off int, glued bool) (int, bool) {
		t := wrapperText{i: j, off: off, opt: opt}
		words := 1
		if !glued {
			t.i, t.off, words = j+1, 0, 2
		}
		isArgv := slices.Contains(spec.argv, opt)
		sink, isSink := spec.sinkText(opt, t.i, t.off)
		switch {
		case isArgv:
			if glued {
				t.n = 1 // fd --exec=CMD: the program alone
			} else {
				end := j + 1
				for end < len(argv) && argv[end] != ";" {
					end++
				}
				t.n, words = end-(j+1), end-j
				if end < len(argv) {
					words++ // the ";"
				}
			}
		case isSink:
			t = sink
		default:
			return 0, false
		}
		if t.i < len(argv) && (t.n > 0 || !isArgv) {
			r.texts = append(r.texts, t)
		}
		return words, true
	}
	if strings.HasPrefix(a, "--") || spec.dashLong {
		long := a
		if !strings.HasPrefix(a, "--") {
			long = "-" + a // go test -exec, gdb -ex
		}
		name, _, glued := strings.Cut(long, "=")
		name = spec.longName(name)
		cmd := mark(name)
		if n, ok := value(name, strings.IndexByte(a, '=')+1, glued); ok {
			return n, cmd
		}
		if slices.Contains(spec.optText, name) {
			if glued {
				r.texts = append(r.texts, wrapperText{i: j, off: strings.IndexByte(a, '=') + 1, opt: name})
			}
			return 1, cmd
		}
		n, known := spec.long[name]
		switch {
		case spec.longSelf:
			return 1, cmd
		case !known && !cmd && !slices.Contains(spec.stopOpts, name) && !slices.Contains(spec.shellOpts, name) &&
			!slices.Contains(spec.textCmd, name):
			r.unsure = true
			return 1, cmd
		case glued:
			return 1, cmd
		}
		return 1 + n, cmd
	}
	for _, o := range spec.sinkOpts() {
		// A sink option of more than one letter after one dash (zip -TT
		// CMD, -TTCMD) is the word, not a cluster.
		if len(o) > 2 && o[1] != '-' && strings.HasPrefix(a, o) {
			cmd := mark(o)
			n, _ := value(o, len(o), len(a) > len(o))
			return n, cmd
		}
	}
	cmd := false
	for k := 1; k < len(a); k++ {
		c := a[k]
		opt := "-" + string(c)
		cmd = mark(opt) || cmd
		if slices.Contains(spec.flagText, opt) {
			for _, f := range []byte(a[k+1:]) {
				if strings.IndexByte(spec.flags, f) < 0 {
					r.unsure = true
				}
			}
			n, _ := value(opt, 0, false)
			return n, cmd
		}
		if n, ok := value(opt, k+1, k+1 < len(a)); ok {
			return n, cmd
		}
		if slices.Contains(spec.optText, opt) {
			if k+1 < len(a) {
				r.texts = append(r.texts, wrapperText{i: j, off: k + 1, opt: opt})
			}
			return 1, cmd
		}
		if strings.IndexByte(spec.vals, c) >= 0 {
			if k+1 < len(a) {
				return 1, cmd
			}
			return 2, cmd
		}
		if strings.IndexByte(spec.optVals, c) >= 0 {
			return 1, cmd
		}
		if strings.IndexByte(spec.flags, c) < 0 && !slices.Contains(spec.stopOpts, opt) &&
			!slices.Contains(spec.shellOpts, opt) && !slices.Contains(spec.cmdOpts, opt) &&
			!slices.Contains(spec.textCmd, opt) {
			r.unsure = true
		}
	}
	return 1, cmd
}

// sinkText returns the text that the option opt runs when it is a text,
// split or read option of spec and its value is argv[i] from byte off on.
func (spec wrapperSpec) sinkText(opt string, i, off int) (wrapperText, bool) {
	t := wrapperText{i: i, off: off, opt: opt, input: slices.Contains(spec.input, opt)}
	switch {
	case slices.Contains(spec.text, opt):
	case slices.Contains(spec.split, opt):
		t.split = true
	case spec.read[opt] != nil:
		t.read = spec.read[opt]
	default:
		return t, false
	}
	return t, true
}

// isOldStyleCluster reports whether a first word is a cluster of option
// letters written without a dash (tar xzf).
func isOldStyleCluster(a string) bool {
	if a == "" {
		return false
	}
	for _, c := range a {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// readOldStyle reads the old-style option cluster argv[1] (tar cIf PROG
// A.TAR): each letter that takes a value takes the next word not yet taken,
// in order. It returns the index of the first word after those values.
func readOldStyle(spec wrapperSpec, argv []string, r *wrapperRead, st *wrapperOptState) int {
	next := 2
	for _, c := range argv[1] {
		opt := "-" + string(c)
		st.stop = st.stop || slices.Contains(spec.stopOpts, opt)
		t, sink := spec.sinkText(opt, next, 0)
		switch {
		case sink:
			if next < len(argv) {
				r.texts = append(r.texts, t)
			}
			next++
		case strings.IndexByte(spec.vals, byte(c)) >= 0:
			next++
		}
	}
	return min(next, len(argv))
}

// shellWrapperProgs are the wrappers that run the command in their trailing
// words. Left unstripped, `sudo rm -rf /` or `env rm -rf /` would be
// classified on the wrapper (`sudo`/`env`, benign) and the real destructive
// command hidden.
var shellWrapperProgs = func() map[string]bool {
	m := map[string]bool{}
	for name, spec := range wrapperSpecs {
		if !spec.noCmd {
			m[name] = true
		}
	}
	return m
}()

// wrapperValueOpts lists, per wrapper, the options that take the next word
// as their value (`env -u NAME`, `sudo -u USER`, `xargs -I REPL`), read
// from wrapperSpecs.
var wrapperValueOpts = func() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for name, spec := range wrapperSpecs {
		m := map[string]bool{}
		for _, c := range spec.vals {
			m["-"+string(c)] = true
		}
		for o, n := range spec.long {
			if n > 0 {
				m[o] = true
			}
		}
		for _, o := range append(slices.Clone(spec.text), spec.split...) {
			m[o] = true
		}
		out[name] = m
	}
	return out
}()

// wrapperCallRuns returns what one wrapper call runs besides its trailing
// command: its texts, and the shell it starts on standard input when no
// command follows.
func wrapperCallRuns(prog string, r wrapperRead, words []shellToken) []shellRun {
	var runs []shellRun
	for _, t := range r.texts {
		if t.stdin {
			runs = append(runs, shellRun{stdin: true, what: strings.TrimSpace(prog + " " + t.opt), fresh: true})
			continue
		}
		w := words[t.i]
		what := prog + " -c"
		if t.split {
			what = prog + " -S"
		}
		if t.opt != "" {
			what = prog + " " + t.opt
		}
		var tr []shellRun
		if t.n > 0 || t.read != nil {
			tr = wrapperTextRuns(t, words, what)
		} else {
			text := w.value
			if t.off <= len(text) {
				text = text[t.off:]
			}
			tr = []shellRun{{text: text, marked: markedFrom(wordMarked(w), t.off), unread: w.unresolved, what: what, fresh: true, src: []shellToken{w}}}
		}
		if t.input {
			for k := range tr {
				tr[k].reads = words[1:]
			}
		}
		if t.opt == "--filter" && (prog == "split" || prog == "gsplit") {
			tr = splitFilterRuns(prog, tr, words)
		}
		runs = append(runs, tr...)
	}
	if r.shell {
		runs = append(runs, shellRun{stdin: true, what: prog, fresh: true})
	}
	return runs
}

// wrapperTextRuns returns the runs of a text that is a command in words
// (fd -x CMD ARGS), words joined with spaces (watchexec CMD…), or what a
// reader finds in a value (ssh -o ProxyCommand=TEXT). A text that holds an
// expansion the guard cannot read is unread; so is a command whose program
// word holds one, and a value the reader cannot read.
func wrapperTextRuns(t wrapperText, words []shellToken, what string) []shellRun {
	n := max(t.n, 1)
	if t.i+n > len(words) {
		n = len(words) - t.i
	}
	src := words[t.i : t.i+n]
	marked := make([]string, len(src))
	for k, w := range src {
		marked[k] = w.marked
		if marked[k] == "" {
			marked[k] = w.value
		}
	}
	marked[0] = markedFrom(marked[0], t.off)
	var texts []string
	ok := true
	switch {
	case t.read != nil:
		texts, ok = t.read(marked)
	case t.space:
		texts = []string{strings.Join(marked, " ")}
	case strings.ContainsRune(marked[0], shellUnresolvedMark):
		ok = false
	default:
		quoted := make([]string, len(marked))
		for k, m := range marked {
			quoted[k] = shellQuoteWord(m)
		}
		texts = []string{strings.Join(quoted, " ")}
	}
	var runs []shellRun
	for _, text := range texts {
		mark := string(rune(shellUnresolvedMark))
		runs = append(runs, shellRun{text: strings.ReplaceAll(text, mark, ""), marked: text, unread: strings.Contains(text, mark),
			what: what, fresh: true, src: src})
	}
	if !ok {
		runs = append(runs, shellRun{unread: true, what: what, fresh: true, src: src})
	}
	return runs
}

// markedFrom returns the marked word m from the byte off of its value on:
// the marks before that byte are skipped.
func markedFrom(m string, off int) string {
	for k := 0; k < len(m) && off > 0; k++ {
		if m[k] != shellUnresolvedMark {
			off--
		}
		if off == 0 {
			return m[k+1:]
		}
	}
	return m
}

// wrapperSpecOf returns the grammar of the wrapper that word names, and
// the wrapperSpecs key it found. The base name is tried as written first,
// so a name in upper case that is its own program (R, Rscript) is found;
// then without .exe; then as programName reads it (cmd.EXE and SU on
// Windows and macOS, whose file names ignore case).
func wrapperSpecOf(word string) (wrapperSpec, string, bool) {
	base := stdpath.Base(strings.ReplaceAll(word, `\`, "/"))
	if spec, ok := wrapperSpecs[base]; ok {
		return spec, base, true
	}
	if n := len(base) - len(".exe"); n > 0 && strings.EqualFold(base[n:], ".exe") {
		if spec, ok := wrapperSpecs[base[:n]]; ok {
			return spec, base[:n], true
		}
	}
	prog := programName(word)
	spec, ok := wrapperSpecs[prog]
	return spec, prog, ok
}

// isNoCmdWrapper reports whether word names a wrapper that takes no
// trailing command (su, script, cmd).
func isNoCmdWrapper(word string) bool {
	spec, _, ok := wrapperSpecOf(word)
	return ok && spec.noCmd
}

// noCmdWrapperRuns returns what a wrapper that takes no trailing command
// runs (su -c TEXT, script with no -c), when words start with one. The
// readers do not peel it (unwrapShellWrappers), so commandRuns reads it as
// the command.
func noCmdWrapperRuns(words []shellToken) ([]shellRun, bool) {
	spec, prog, ok := wrapperSpecOf(words[0].value)
	if !ok || !spec.noCmd {
		return nil, false
	}
	r, ok := readWrapper(spec, wordValues(words))
	if !ok || r.cmd {
		return nil, false
	}
	return wrapperCallRuns(prog, r, words), true
}

// wrapperRuns returns the texts that the wrappers before a command run,
// and the shell a wrapper with no command starts on standard input, read
// from words, the command with its wrappers (sudo -s; env -S TEXT; chroot
// DIR). A wrapper that takes no trailing command (su, script) is the
// command, and commandRuns reads it. unsure reports a wrapper option the
// grammar does not know.
func wrapperRuns(words []shellToken) (runs []shellRun, unsure bool) {
	for n := 0; n < 64; n++ {
		words = stripShellGrammar(words)
		if len(words) == 0 || words[0].unresolved {
			return runs, unsure
		}
		spec, prog, ok := wrapperSpecOf(zshCommandName(words[0].value))
		if cut := commandRunnerCut(wordValues(words)); cut > 0 {
			// parallel CMD ::: ARGS: the texts it runs, then the command.
			if r, read := readWrapper(spec, wordValues(words)); ok && spec.noCmd && read {
				runs = append(runs, wrapperCallRuns(prog, r, words)...)
			}
			words = words[cut:]
			continue
		}
		if !ok {
			return runs, unsure
		}
		r, ok := readWrapper(spec, wordValues(words))
		if !ok || spec.noCmd && !r.cmd {
			return runs, unsure
		}
		unsure = unsure || r.unsure
		runs = append(runs, wrapperCallRuns(prog, r, words)...)
		if !r.cmd {
			return runs, unsure
		}
		words = words[r.n:]
	}
	return runs, true
}
