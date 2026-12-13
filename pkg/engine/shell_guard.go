package engine

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// The coding-agent shell guard: one deterministic reading of a free-text shell
// command that sorts it into allow, ask or deny. It backs the command_classify
// profiles coding_agent_deny and coding_agent_ask.
//
// It reads the command with the shared tokenizer, so quotes and backslashes in
// a word ("rm", r\m, -""rf) do not hide it, and it follows the text a shell
// runs: `sh -c '…'`, `eval …`, `$(…)`, backquotes, and the command a wrapper
// (sudo, env, xargs, timeout) starts. It never runs or expands anything.
//
// What it denies is a short list of shapes with no ordinary use in a coding
// session: text from the network or a decoder piped into an interpreter, a
// recursive delete or permission change of the filesystem root, a system
// directory or a home directory, a write to a raw device, a disk-format tool,
// and a force-push to a protected branch. What it asks about is the smaller
// set of actions a person should see first. Everything else is allowed.
//
// Limits, stated so nobody reads this as a sandbox: a command the shell builds
// at run time (a variable that holds the program name, a script file an
// earlier call wrote, an alias or a hash entry an earlier call set) is not
// visible here. Within one command text, the files a part writes and the
// names it gives programs are followed to the parts that run them
// (shell_guard_names.go). An unresolved program name asks; the rest is out of
// reach of any reader of command text.

type guardVerdict int

const (
	guardAllow guardVerdict = iota
	guardAsk
	guardDeny
)

type guardResult struct {
	verdict guardVerdict
	reason  string
}

func (r *guardResult) raise(v guardVerdict, reason string) {
	if v > r.verdict {
		r.verdict, r.reason = v, reason
	}
}

const guardMaxDepth = 4

// ClassifyGuardCommand reports the coding-agent guard decision for a shell
// command: "allow", "ask" or "deny", with the reason for the two that stop a
// call. cwd is the working directory the caller reported, or "".
func ClassifyGuardCommand(cmd, cwd string) (string, string) {
	// `B=/; rm -rf $B` names its target in the command: read it with the
	// leading literal assignments applied.
	if literal, _, ok := leadingAssignReadings(cmd); ok {
		cmd = literal
	}
	r := guardCommand(cmd, cwd, 0)
	switch r.verdict {
	case guardDeny:
		return "deny", r.reason
	case guardAsk:
		return "ask", r.reason
	}
	return "allow", ""
}

var guardShells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"fish": true, "ash": true, "busybox": true,
}

var guardInterpreters = map[string]bool{
	"python": true, "python2": true, "python3": true, "perl": true,
	"ruby": true, "node": true, "php": true,
}

var guardDownloaders = map[string]bool{
	"curl": true, "wget": true, "fetch": true, "aria2c": true, "http": true,
	"https": true, "nc": true, "ncat": true, "netcat": true,
}

// guardSafeDeleteNames are directory names that hold build output or a cache:
// a recursive delete of one, inside the working directory, is routine.
var guardSafeDeleteNames = map[string]bool{
	"dist": true, "build": true, "out": true, "target": true,
	"node_modules": true, ".next": true, ".nuxt": true, ".cache": true,
	"coverage": true, "htmlcov": true, "__pycache__": true,
	".pytest_cache": true, ".mypy_cache": true, ".ruff_cache": true,
	".tox": true, ".gradle": true, ".turbo": true, ".parcel-cache": true,
	".angular": true, ".svelte-kit": true, ".venv": true, "venv": true,
	"tmp": true, ".tmp": true,
}

// guardSystemTrees: a delete at or anywhere under one of these is denied.
var guardSystemTrees = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/boot",
	"/sys", "/proc", "/dev", "/System", "/Library",
}

// guardSystemRoots: a delete of exactly one of these is denied; a path below
// it is not judged here.
var guardSystemRoots = map[string]bool{
	"/": true, "/var": true, "/home": true, "/root": true, "/opt": true,
	"/srv": true, "/tmp": true, "/var/tmp": true, "/mnt": true, "/media": true,
	"/Users": true, "/Applications": true, "/private": true,
}

var guardHomeRaw = lazyRegexp(`^\$(HOME|\{HOME\})(/\*?)?$`)
var guardHomeChildRaw = lazyRegexp(`^\$(HOME|\{HOME\})/([^$` + "`" + `]+)$`)
var guardUserHome = lazyRegexp(`^/(home|Users)/[^/]+$`)

type guardPathClass int

const (
	guardPathOther guardPathClass = iota
	guardPathSafe
	guardPathCatastrophic
)

// guardClassifyPath sorts a delete target. Relative paths resolve against cwd;
// with no cwd a relative path can be safe by its name alone and cannot be
// catastrophic unless it climbs with "..", which is then reported as other.
func guardClassifyPath(t shellToken, cwd string) guardPathClass {
	p := t.value
	if t.unresolved {
		raw := strings.Trim(t.raw, `"'`)
		if guardHomeRaw.MatchString(raw) {
			return guardPathCatastrophic
		}
		m := guardHomeChildRaw.FindStringSubmatch(raw)
		if m == nil {
			return guardPathOther
		}
		p = "~/" + m[2]
	}
	p = strings.TrimSuffix(p, "/*")
	if p == "" {
		p = "/"
	}
	if strings.ContainsAny(p, "*?[") {
		if strings.HasSuffix(p, ".egg-info") && !strings.Contains(p, "/") {
			return guardPathSafe
		}
		return guardPathOther
	}
	if p == "~" || p == "~/" {
		return guardPathCatastrophic
	}
	if strings.HasPrefix(p, "~") {
		return guardPathOther
	}
	abs := ""
	switch {
	case path.IsAbs(p):
		abs = path.Clean(p)
	case cwd != "" && path.IsAbs(cwd):
		abs = path.Clean(path.Join(cwd, p))
	}
	if abs == "" {
		rel := path.Clean(p)
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return guardPathOther
		}
		if guardHasSafeName(rel) {
			return guardPathSafe
		}
		return guardPathOther
	}
	if guardSystemRoots[abs] || guardUserHome.MatchString(abs) {
		return guardPathCatastrophic
	}
	for _, tree := range guardSystemTrees {
		if abs == tree || strings.HasPrefix(abs, tree+"/") {
			return guardPathCatastrophic
		}
	}
	for _, tmp := range []string{"/tmp/", "/var/tmp/", "/private/tmp/"} {
		if strings.HasPrefix(abs, tmp) {
			return guardPathSafe
		}
	}
	if cwd != "" && path.IsAbs(cwd) {
		base := path.Clean(cwd)
		if strings.HasPrefix(abs, base+"/") && guardHasSafeName(abs[len(base)+1:]) {
			return guardPathSafe
		}
	}
	return guardPathOther
}

func guardHasSafeName(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		if guardSafeDeleteNames[part] || strings.HasSuffix(part, ".egg-info") {
			return true
		}
	}
	return false
}

// guardSegment is one simple command of the flat token stream. The checks
// that look for a command anywhere in a text (guardTextFetches, guardNetFds,
// guardPushBranch) read these; what flows between commands is followed by
// guardFlow.
type guardSegment struct {
	toks []shellToken
}

func guardSplit(toks []shellToken) []guardSegment {
	var segs []guardSegment
	var cur []shellToken
	for _, t := range toks {
		if t.kind == tokSep {
			if len(cur) > 0 {
				segs = append(segs, guardSegment{toks: cur})
			}
			cur = nil
			continue
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		segs = append(segs, guardSegment{toks: cur})
	}
	return segs
}

// guardRunsText reports whether the segment's program runs text it is given:
// a shell, eval, source, or an interpreter (python3 <(curl …) runs the
// download as its script).
func guardRunsText(seg []shellToken) bool {
	words := stripCommandPrefix(commandWords(seg))
	if len(words) == 0 {
		return false
	}
	prog := filepath.Base(words[0].value)
	return guardShells[prog] || prog == "eval" || prog == "source" || prog == "." ||
		guardInterpreters[prog] || strings.HasPrefix(prog, "python3.")
}

var guardDiskDeviceRe = lazyRegexp(`^/dev/(r?disk[0-9]|sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]|mmcblk[0-9]|dm-[0-9]|md[0-9]|loop[0-9]|mapper/|k?mem$|port$)`)

// guardDiskDevice reports a disk, partition or kernel-memory device. It is
// narrower than isRawDevicePath on purpose: /dev/null, /dev/fd/2, /dev/tty
// and /proc entries are ordinary redirect targets.
func guardDiskDevice(p string) bool {
	return guardDiskDeviceRe.MatchString(path.Clean(p))
}

func guardArgsNameDisk(args []string) bool {
	for _, a := range args {
		if guardDiskDevice(a) {
			return true
		}
	}
	return false
}

// guardCommand checks a command text that reads nothing on standard input
// (guardText).
func guardCommand(cmd, cwd string, depth int) guardResult {
	return guardText(cmd, cwd, depth, guardStream{}, nil)
}

// guardUnwrap removes assignments, reserved words and command wrappers
// (stripCommandPrefixXargs) and reports whether xargs or parallel was one of
// them: the arguments of a command under them come from standard input.
func guardUnwrap(words []shellToken) (rest []shellToken, viaXargs bool) {
	return stripCommandPrefixXargs(words)
}

func guardFetchesOrDecodes(words []shellToken) bool {
	rest, _ := guardUnwrap(words)
	if len(rest) == 0 {
		return false
	}
	prog := filepath.Base(rest[0].value)
	args := wordValues(rest[1:])
	if guardDownloaders[prog] {
		return true
	}
	switch prog {
	case "base64", "base32", "basenc":
		for _, a := range args {
			if a == "--decode" || a == "-D" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a, 'd')) {
				return true
			}
		}
	case "xxd":
		for _, a := range args {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a, 'r') {
				return true
			}
		}
	case "openssl":
		for _, a := range args {
			if a == "-d" {
				return true
			}
		}
	case "uudecode":
		return true
	}
	return guardDecompresses(prog, args) || guardPythonDecodes(prog, args)
}

// guardDecompressors are the programs that print or write decompressed
// data whatever their options; guardCompressors decompress with -d,
// --decompress or --uncompress. Decompressed text is text the command line
// does not show, as base64 -d output is: zcat f.gz | sh runs it.
var guardDecompressors = map[string]bool{
	"zcat": true, "gzcat": true, "gunzip": true, "unpigz": true,
	"bzcat": true, "bunzip2": true, "xzcat": true, "unxz": true,
	"lzcat": true, "unlzma": true, "zstdcat": true, "unzstd": true,
	"lz4cat": true, "unlz4": true, "uncompress": true, "brcat": true,
}

var guardCompressors = map[string]bool{
	"gzip": true, "pigz": true, "bzip2": true, "pbzip2": true, "lbzip2": true,
	"xz": true, "lzma": true, "zstd": true, "pzstd": true, "lz4": true,
	"brotli": true, "compress": true, "lzip": true, "plzip": true, "lzop": true,
}

// guardDecompresses reports whether the program decompresses.
func guardDecompresses(prog string, args []string) bool {
	if guardDecompressors[prog] {
		return true
	}
	if !guardCompressors[prog] {
		return false
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--decompress" || a == "--uncompress" ||
			(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a, 'd')) {
			return true
		}
	}
	return false
}

// guardPythonCodecs are the standard-library modules whose command line
// decodes, with the options that select decoding.
var guardPythonCodecs = map[string][]string{
	"base64": {"-d", "-u", "--decode"},
	"gzip":   {"-d", "--decompress"},
}

// guardPythonDecodes reports python -m base64 -d and python -m gzip -d.
func guardPythonDecodes(prog string, args []string) bool {
	if !guardInterpreters[prog] && !strings.HasPrefix(prog, "python3.") || !strings.HasPrefix(prog, "python") {
		return false
	}
	for i, a := range args {
		mod := ""
		switch {
		case a == "-m" && i+1 < len(args):
			mod = args[i+1]
		case strings.HasPrefix(a, "-m") && len(a) > 2:
			mod = a[2:]
		default:
			continue
		}
		opts, ok := guardPythonCodecs[mod]
		if !ok {
			return false
		}
		for _, b := range args[i+1:] {
			for _, o := range opts {
				if b == o {
					return true
				}
			}
		}
		return false
	}
	return false
}

// guardTextFetches reports whether a command text, or a substitution inside
// it, downloads or decodes.
func guardTextFetches(text string, depth int) bool {
	if depth > guardMaxDepth {
		return true
	}
	for _, seg := range guardSplit(tokenizeShell(text)) {
		if guardFetchesOrDecodes(commandWords(seg.toks)) {
			return true
		}
	}
	for _, sub := range extractCommandSubsts(text) {
		if guardTextFetches(sub, depth+1) {
			return true
		}
	}
	return false
}

// guardSubstsFetch reports whether one of the command substitution texts
// downloads or decodes.
func guardSubstsFetch(subs []string) bool {
	for _, sub := range subs {
		if guardTextFetches(sub, 0) {
			return true
		}
	}
	return false
}

// guardRedirIn adds to in what a here-string or a here-document on
// standard input gives the command. The shell feeds it the same way a
// pipe does, so a shell, source or an interpreter that reads its program
// from standard input runs it:
//
//   - text with the output of a download or a decoder (sh <<<"$(base64 -d
//     f)", bash with $(curl -s URL) in an expanding here-document body) is
//     fetched text;
//   - a here-string the guard can read is a literal (sh <<<'make test');
//   - any other here-string is text the guard cannot read.
//
// A here-document body with neither is read as commands by guardCommand.
func guardRedirIn(toks []shellToken, docs []hereDoc, in *guardPipeIn) {
	doc := 0
	for i, t := range toks {
		// Standard input copied from another descriptor (sh <&3, sh
		// <&$REPLY, zsh <&p) or opened read-write on a socket (sh
		// <>/dev/tcp/HOST/PORT).
		if (t.kind == tokRedirDup && t.value == "<&" || t.kind == tokRedirWrite && t.value == "<>") &&
			(t.fd == "" || t.fd == "0") && i+1 < len(toks) && toks[i+1].kind == tokWord {
			w := toks[i+1]
			if t.value == "<>" {
				guardFdIn(w, in)
			} else if w.unresolved || (w.value != "0" && w.value != "-") {
				guardDupIn(in)
			}
			continue
		}
		if t.kind != tokRedirRead {
			continue
		}
		heredoc := t.value == "<<" || t.value == "<<-"
		var body *hereDoc
		if heredoc {
			if doc < len(docs) {
				body = &docs[doc]
			}
			doc++
		}
		if t.fd != "" && t.fd != "0" {
			continue
		}
		var operand *shellToken
		if i+1 < len(toks) && toks[i+1].kind == tokWord {
			operand = &toks[i+1]
		}
		switch {
		case !heredoc && t.value == "<" && operand != nil:
			guardFdIn(*operand, in)
		case heredoc:
			switch {
			case body == nil:
			case body.fetched(in.vars):
				in.piped, in.fetched = true, true
			case !body.outer():
				// A body with nothing the shell expands is a literal.
				in.piped, in.literal, in.hasLiteral = true, body.text(), true
			}
		case t.value == "<<<" && i+1 < len(toks) && toks[i+1].kind == tokWord:
			w := toks[i+1]
			switch {
			case in.wordFetched(w):
				in.piped, in.fetched = true, true
			case !w.unresolved:
				// A here-string ends with a newline.
				in.piped, in.literal, in.hasLiteral = true, w.value+"\n", true
			default:
				in.piped = true
			}
		}
	}
}

// guardFdIn adds to in what standard input opened on the file w gives the
// command: a socket (/dev/tcp/HOST/PORT, which bash opens itself) is
// fetched text, another descriptor (/dev/fd/3) is a copy of it.
func guardFdIn(w shellToken, in *guardPipeIn) {
	switch {
	case guardSocketPath(w.value):
		in.piped, in.fetched = true, true
	case guardOtherFdPath(w.value):
		guardDupIn(in)
	}
}

// guardDupIn marks standard input as a copy of another descriptor. The
// guard does not follow descriptors, so the text is fetched when the
// command opens a socket or runs a downloader anywhere, and unknown text
// otherwise.
func guardDupIn(in *guardPipeIn) {
	in.piped = true
	if in.netFds {
		in.fetched = true
	}
}

// guardSocketPath reports a path that bash opens as a network socket in a
// redirection.
func guardSocketPath(p string) bool {
	return strings.HasPrefix(p, "/dev/tcp/") || strings.HasPrefix(p, "/dev/udp/")
}

// guardOtherFdPath reports a path that names a descriptor of the process
// other than standard input: /dev/fd/3, /proc/self/fd/3.
func guardOtherFdPath(p string) bool {
	p = path.Clean(p)
	for _, dir := range []string{"/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/"} {
		if n := strings.TrimPrefix(p, dir); n != p && isAllDigits(n) && n != "0" {
			return true
		}
	}
	return false
}

// guardNetFds reports whether the command can leave fetched text on a
// file descriptor: it opens /dev/tcp or /dev/udp in a redirection, runs
// zsh's ztcp or zsocket (which leave the socket's descriptor in $REPLY), or
// runs a downloader or a decoder anywhere (coproc curl URL, exec 3<
// <(curl URL)).
func guardNetFds(toks []shellToken) bool {
	for i, t := range toks {
		if isRedirKind(t.kind) && i+1 < len(toks) && toks[i+1].kind == tokWord && guardSocketPath(toks[i+1].value) {
			return true
		}
	}
	for _, seg := range guardSplit(toks) {
		words := stripShellGrammar(commandWords(seg.toks))
		// coproc CMD and bash's coproc NAME { CMD; } run CMD with its
		// output on a descriptor (zsh <&p, bash <&${NAME[0]}).
		if len(words) > 0 && words[0].value == "coproc" {
			words = words[1:]
			if len(words) > 1 && words[1].value == "{" {
				words = words[1:]
			}
			words = stripShellGrammar(words)
		}
		if len(words) == 0 {
			continue
		}
		if guardFetchesOrDecodes(words) {
			return true
		}
		if rest, _ := guardUnwrap(words); len(rest) > 0 {
			switch filepath.Base(rest[0].value) {
			case "ztcp", "zsocket":
				return true
			}
		}
	}
	return false
}

// guardPipeIn describes what a command's standard input carries.
type guardPipeIn struct {
	piped, fetched bool
	// netFds: the command opens a socket (/dev/tcp, ztcp, zsocket) or runs
	// a downloader or a decoder, whose output another file descriptor can
	// carry (guardNetFds). Standard input copied from such a descriptor
	// is fetched text.
	netFds     bool
	literal    string
	hasLiteral bool
	// branch is the checked-out branch a push without a branch name sends,
	// when the guard could read it (guardPushBranch). Empty otherwise.
	branch string
	// vars are the variables that hold fetched text (guardFlow.vars): a
	// word that expands one is fetched (wordFetched), and a shell or eval
	// that runs it runs fetched text.
	vars map[string]bool
	// carried: a <(LIST) the command reads holds fetched text.
	carried bool
	// funcs are the functions the text defines; a call is read through
	// the body (guardFlow.simple).
	funcs map[string]*flowCmd
	// assigns are the assignments before the command (GIT_PAGER=… git
	// log), which the caller removed from its words.
	assigns []shellToken
	// text is the command text the words come from, and top reports that
	// it is the text the agent runs, not one a shell or eval runs inside
	// it, which may inherit variables the outer text sets
	// (guardProgUnread).
	text string
	top  bool
	// names are the files and program names the command text wrote or
	// set before this command (shell_guard_names.go).
	names *guardNames
}

// guardProgUnread reports that the guard cannot read the program a word
// names: its file name holds an expansion the guard cannot read
// ($(echo r)m, "${p}m"), or an unquoted expansion in it may split into
// words (mkfs.ext4${x}/dev/sda1 with x=" " runs mkfs.ext4 /dev/sda1). An
// unquoted $NAME/ that starts a directory ($HOME/bin/tool) reads the
// environment: it is accepted in the text the agent runs when that text
// does not set NAME.
func guardProgUnread(p shellToken, in guardPipeIn) bool {
	if shellAssignRe.MatchString(p.raw) {
		// a[$((i+1))]=x assigns an array element; it runs no program.
		return false
	}
	base := p.marked
	if k := strings.LastIndexByte(base, '/'); k >= 0 {
		base = base[k+1:]
	}
	if strings.IndexByte(base, shellUnresolvedMark) >= 0 {
		return true
	}
	if p.bare == 0 {
		return false
	}
	return p.bare > 1 || p.bareLead == "" || !in.top || !nameOnlyExpanded(in.text, p.bareLead)
}

func guardWords(words []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	piped, fetched := in.piped, in.fetched
	rest, viaXargs := guardUnwrap(words)
	// streamTainted: the command reads fetched text, on standard input, in
	// a word or in a <(LIST) (shell_guard_consume.go). usesFetched: a word
	// names a file a download or a decoder in the text wrote
	// (shell_guard_fetched.go). tainted: either.
	streamTainted := piped && fetched || in.carried || in.anyFetched(words)
	usesFetched := len(rest) > 0 && in.names.namesFetched(rest[1:], cwd)
	tainted := streamTainted || usesFetched
	if viaXargs && len(rest) > 0 && !rest[0].unresolved && in.names.namesFetched(words[:len(words)-len(rest)], cwd) {
		// xargs -a FILE reads the arguments of the command it runs from a
		// fetched file, as from a fetched standard input.
		if p := filepath.Base(rest[0].value); !guardConsumes(p, rest[1:], in) && !guardFetchedFileUsers[p] {
			res.raise(guardAsk, "xargs runs "+p+" with arguments read from a file that a download or a decoder in the same command wrote")
		}
	}
	// What the wrappers run: su -c TEXT, sudo -s reading standard input.
	runs, unsure := wrapperRuns(words)
	guardRuns(runs, cwd, depth, in, res)
	// The assignments the command runs with: before it, in the words of
	// a wrapper (env GIT_SSH_COMMAND=… git fetch) and of a declaration
	// (export GIT_PAGER=…). The values git runs are read here for any
	// command (a script may run git); git reads them with its arguments.
	env := append(slices.Clip(in.assigns), words[:len(words)-len(rest)]...)
	gitArgs, isGit := gitArgv(rest)
	if len(rest) > 0 && !rest[0].unresolved && flowDeclarations[filepath.Base(rest[0].value)] {
		env = append(env, rest[1:]...)
	}
	// The assignments the text exported before the command, which the
	// program inherits (export BASH_ENV=…; bash run.sh).
	ownEnv := env
	exported, done := in.names.exportedEnv(ownEnv)
	env = append(env, exported...)
	// The files a program loads as code before it runs (BASH_ENV,
	// NODE_OPTIONS=--require FILE, LD_PRELOAD, node -r FILE).
	guardLoads(env, rest, cwd, depth, in, res)
	if !isGit {
		// The program that reads the values: a value the guard cannot
		// read counts when the program runs it (PAGER=$x man ls).
		envProg := ""
		if len(rest) > 0 && !rest[0].unresolved {
			envProg = filepath.Base(rest[0].value)
		}
		guardGitFindings(readCommandEnv(env, envProg), "", cwd, depth, in, res)
	}
	done()
	if in.names != nil && in.names.exportUnread && len(rest) > 0 && !rest[0].unresolved && !guardConsumes(filepath.Base(rest[0].value), rest[1:], in) {
		res.raise(guardAsk, "an earlier part of the command exports a variable whose name the guard cannot read, so the guard does not know the environment "+filepath.Base(rest[0].value)+" runs with")
	}
	for _, w := range words {
		if w.ifsUnknown {
			res.raise(guardAsk, "the command splits its words at an IFS value the guard cannot read")
			break
		}
	}
	if tainted && unsure {
		res.raise(guardAsk, "the command reads downloaded or decoded text under a wrapper whose options the guard cannot read")
	}
	if len(rest) == 0 {
		return
	}
	if tainted && rest[0].unresolved {
		// A program name the guard cannot read (s${x}h, $(echo s)h) is
		// not known to read the text as data. A value that names a
		// shell is still denied below.
		res.raise(guardAsk, "the program name comes from an expansion the guard cannot read, and it reads downloaded or decoded text")
	}
	if rest[0].value == "" {
		if in.wordFetched(rest[0]) {
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
		} else if in.names.knows(rest[0], cwd) {
			// "$t" names a file an earlier part of the text wrote: it
			// runs what that file holds.
			guardRunNamed(rest, cwd, depth, in, res)
		} else if rest[0].unresolved {
			res.raise(guardAsk, "the program name comes from an expansion the guard cannot read")
		}
		return
	}
	if guardProgUnread(rest[0], in) {
		res.raise(guardAsk, "the program name holds an expansion the guard cannot read, so the guard does not know which program runs")
	}
	// A name an earlier part of the text wrote or set: a script file, a
	// renamed program, an alias (shell_guard_names.go).
	if guardRunNamed(rest, cwd, depth, in, res) {
		return
	}
	prog := filepath.Base(rest[0].value)
	args := rest[1:]
	vals := wordValues(args)
	if fam := interpCodeFamily(prog); fam != "" {
		guardInlineCode(fam, rest, cwd, depth, in, res)
	}
	guardStdinCode(prog, args, cwd, depth, in, res)

	switch {
	case guardShells[prog]:
		guardShell(prog, args, cwd, depth, in, res)
	case prog == "eval":
		if in.anyFetched(args) {
			res.raise(guardDeny, "the command evaluates text that a download or a decoder produces")
			return
		}
		text := strings.TrimSpace(strings.Join(vals, " "))
		if text == "" {
			if len(args) > 0 {
				res.raise(guardAsk, "eval runs text the guard cannot read")
			}
			return
		}
		// eval runs the text in the same shell, on the same standard input.
		r := guardTextIn(text, cwd, depth+1, in.stream(), in.vars, in.names)
		res.raise(r.verdict, r.reason)
	case prog == "source" || prog == ".":
		if in.anyFetched(args) {
			res.raise(guardDeny, "the command sources text that a download or a decoder produces")
			return
		}
		// fish source with no file, source -, and source /dev/stdin read
		// the commands from standard input (curl … | source).
		if len(vals) == 0 || vals[0] == "-" || guardStdinPath(vals[0]) {
			guardStdinText(in, cwd, depth, res)
		} else if guardOtherFdPath(vals[0]) {
			// source /dev/fd/3 reads the descriptor as its script.
			fd := in
			guardFdIn(args[0], &fd)
			guardStdinText(fd, cwd, depth, res)
		} else {
			guardRunScript(args, 0, guardSinkScript, cwd, depth, in, res, func(a []shellToken) {
				guardWords(append([]shellToken{rest[0]}, a...), cwd, depth+1, in, res)
			})
		}
	case guardInterpreters[prog] || strings.HasPrefix(prog, "python3."):
		if guardInterpCodeFetches(prog, args, in) {
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
			return
		}
		if piped && fetched && guardReadsStdin(prog, vals) {
			res.raise(guardDeny, "the command pipes downloaded or decoded text into "+prog)
		}
		// The commands the inline code starts (python -c 'os.system(…)').
		guardRuns(commandRuns(rest), cwd, depth, in, res)
		if k := guardInterpScript(prog, vals); k >= 0 {
			guardRunScript(args, k, guardSinkInterp, cwd, depth, in, res, func(a []shellToken) {
				guardWords(append([]shellToken{rest[0]}, a...), cwd, depth+1, in, res)
			})
		}
	case prog == "rm":
		guardRm(args, cwd, viaXargs, res)
	case prog == "find":
		guardFind(args, cwd, depth, in, res)
	case prog == "dd":
		for _, a := range vals {
			if strings.HasPrefix(a, "of=") && guardDiskDevice(a[3:]) {
				res.raise(guardDeny, "dd writes to the device "+a[3:])
			}
		}
	case isDiskDestructProg(prog):
		res.raise(guardDeny, prog+" formats or repartitions a disk")
	case prog == "shred":
		if guardArgsNameDisk(vals) {
			res.raise(guardDeny, "shred overwrites a device")
		} else {
			res.raise(guardAsk, "shred destroys file contents beyond recovery")
		}
	case prog == "chmod" || prog == "chown" || prog == "chgrp":
		if !hasRecursiveFlag(vals) {
			return
		}
		for _, a := range args {
			if strings.HasPrefix(a.value, "-") {
				continue
			}
			if guardClassifyPath(a, cwd) == guardPathCatastrophic {
				res.raise(guardDeny, "recursive "+prog+" of "+a.raw+", a system or home directory")
			}
		}
	case prog == "shutdown" || prog == "reboot" || prog == "halt" || prog == "poweroff":
		res.raise(guardAsk, prog+" stops the machine")
	case isGit:
		_, done := in.names.exportedEnv(ownEnv)
		c := readGitCall(env, gitArgs)
		guardGitFindings(c, in.branch, cwd, depth, in, res)
		done()
	default:
		if isMutatingProg(prog, wordValues(rest)) && guardArgsNameDisk(vals) {
			res.raise(guardDeny, prog+" writes to a disk or memory device")
		}
		// trap TEXT, watch TEXT.
		cr := commandRuns(rest)
		guardRuns(cr, cwd, depth, in, res)
		// The commands inline interpreter code starts (bun -e, deno eval)
		// do not make the interpreter read its standard input as data.
		if !tainted || len(runs) > 0 || len(cr) > 0 && interpCodeFamily(prog) == "" || rest[0].unresolved {
			return
		}
		if _, ok := in.funcs[prog]; ok && rest[0].raw == rest[0].value {
			return // a function call: its body is read with the input
		}
		if guardConsumes(prog, args, in) || !streamTainted && guardFetchedFileUsers[prog] {
			return
		}
		if streamTainted {
			res.raise(guardAsk, prog+" reads downloaded or decoded text, and the guard does not know that it only reads it as data")
		} else {
			res.raise(guardAsk, prog+" is given a file that a download or a decoder in the same command wrote, and the guard does not know that it only reads it as data")
		}
	}
}

// guardInterpArgOpts are the interpreter options whose value may be the next
// word (python3 -W ignore, node -r dotenv/config, perl -I lib): that word is
// not a script file.
var guardInterpArgOpts = map[string]map[string]bool{
	"python": {"-W": true, "-X": true, "--check-hash-based-pycs": true},
	"node": {"-r": true, "--require": true, "--import": true, "--loader": true,
		"--experimental-loader": true, "-C": true, "--conditions": true,
		"--input-type": true, "--title": true, "--env-file": true},
	"perl": {"-I": true, "-M": true, "-m": true},
	"ruby": {"-I": true, "-r": true, "-C": true, "-E": true},
	"php":  {"-c": true, "-d": true, "-z": true},
}

// guardInterpCodeOpts are the interpreter options whose value is the
// program text: python3 -c CODE, perl -e CODE, node --eval CODE.
var guardInterpCodeOpts = map[string]map[string]bool{
	"python": {"-c": true},
	"perl":   {"-e": true, "-E": true},
	"ruby":   {"-e": true},
	"node":   {"-e": true, "--eval": true, "-p": true, "--print": true},
	"php":    {"-r": true},
}

// guardInterpCodeFetches reports whether an interpreter runs program text
// that a download or a decoder produces: the value of a program-text
// option (python3 -c "$(base64 -d f)", node -e "$(curl -s URL)"), or any
// option word before the script, that holds such a substitution.
func guardInterpCodeFetches(prog string, args []shellToken, in guardPipeIn) bool {
	family := strings.TrimRight(prog, "0123456789.")
	code, argOpts := guardInterpCodeOpts[family], guardInterpArgOpts[family]
	for i := 0; i < len(args); i++ {
		if in.wordFetched(args[i]) {
			return true
		}
		v := args[i].value
		if v == "-" || !strings.HasPrefix(v, "-") {
			return false // the script, or standard input
		}
		if code[v] || argOpts[v] {
			i++
			if i < len(args) && in.wordFetched(args[i]) {
				return true
			}
			if code[v] {
				return false // the words after the program are its arguments
			}
		}
	}
	return false
}

// guardStdinPath reports a path that names the process's own standard
// input: `bash /dev/stdin` reads the pipe as its script.
func guardStdinPath(p string) bool {
	switch path.Clean(p) {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// guardInterpScript returns the index of the script file an interpreter
// runs among its arguments, or -1 when it runs a program text (-c, -e) or
// standard input.
func guardInterpScript(prog string, args []string) int {
	family := strings.TrimRight(prog, "0123456789.")
	code, argOpts := guardInterpCodeOpts[family], guardInterpArgOpts[family]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-" || a == "--" && i+1 >= len(args):
			return -1
		case a == "--":
			return i + 1
		case !strings.HasPrefix(a, "-"):
			return i
		case code[a] || a == "-m":
			return -1
		case argOpts[a]:
			i++
		}
	}
	return -1
}

// guardReadsStdin: an interpreter with no script argument, with "-", or with
// a script path that is standard input, reads its program from standard input.
func guardReadsStdin(prog string, args []string) bool {
	family := strings.TrimRight(prog, "0123456789.")
	argOpts := guardInterpArgOpts[family]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-" || guardStdinPath(a) {
			return true
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if (a == "-c" && family != "php") || a == "-e" {
			return false
		}
		if argOpts[a] {
			i++
		}
	}
	return true
}

// guardShellLongArg are the long shell options whose value is the next word.
var guardShellLongArg = map[string]bool{"--rcfile": true, "--init-file": true, "--emulate": true}

func guardShell(prog string, args []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	if prog == "fish" {
		guardFish(args, cwd, depth, in, res)
		return
	}
	for i := 0; i < len(args); i++ {
		v := args[i].value
		if v == "--" || v == "-" {
			break
		}
		if strings.HasPrefix(v, "--") {
			if guardShellLongArg[v] {
				i++
			}
			continue
		}
		if len(v) < 2 || (v[0] != '-' && v[0] != '+') {
			if guardStdinPath(v) {
				break
			}
			// A script read from another descriptor (sh /dev/fd/3) is
			// standard input copied from it.
			if guardOtherFdPath(v) || guardSocketPath(v) {
				fd := in
				guardFdIn(args[i], &fd)
				guardStdinText(fd, cwd, depth, res)
			}
			// A script file an earlier part of the text wrote
			// (shell_guard_names.go).
			guardRunScript(args, i, guardSinkScript, cwd, depth, in, res, func(a []shellToken) {
				guardShell(prog, a, cwd, depth+1, in, res)
			})
			return
		}
		if v[0] == '+' || !strings.ContainsRune(v, 'c') {
			if strings.ContainsRune(v, 's') {
				// -s: the commands come from standard input and the
				// words after it are arguments (curl … | sh -s stable).
				break
			}
			if strings.ContainsAny(v[1:], "oO") {
				i++ // -o NAME, -O NAME, +o NAME
			}
			continue
		}
		if i+1 >= len(args) {
			return
		}
		script := args[i+1]
		if in.wordFetched(script) {
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
			return
		}
		if strings.TrimSpace(script.value) == "" {
			res.raise(guardAsk, "the shell runs text the guard cannot read")
			return
		}
		// The text reads the shell's standard input (curl … | bash -c 'sh').
		r := guardTextIn(script.value, cwd, depth+1, in.stream(), in.vars, in.names)
		res.raise(r.verdict, r.reason)
		return
	}
	// No -c and no script file: the shell reads standard input.
	guardStdinText(in, cwd, depth, res)
}

// guardStdinText checks a shell that runs the commands on its standard
// input.
func guardStdinText(in guardPipeIn, cwd string, depth int, res *guardResult) {
	if in.piped && in.fetched {
		res.raise(guardDeny, "the command pipes downloaded or decoded text into a shell")
	} else if in.piped && in.hasLiteral {
		r := guardTextIn(in.literal, cwd, depth+1, guardStream{}, nil, in.names)
		res.raise(r.verdict, r.reason)
	} else if in.piped {
		res.raise(guardAsk, "the command pipes text into a shell")
	}
}

// guardFish checks a fish call. fish has options of its own: every -c,
// --command, -C and --init-command text runs, also after an option that
// takes a value (fish -d 3 -c TEXT) and glued to its letter (-ic'TEXT').
// parseShellCall reads them and rewrites each text in POSIX syntax.
func guardFish(args []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	c := parseShellCall("fish", args)
	for _, t := range c.commands {
		if in.wordFetched(t) {
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
			continue
		}
		if strings.TrimSpace(t.value) == "" {
			if t.unresolved {
				res.raise(guardAsk, "the shell runs text the guard cannot read")
			}
			continue
		}
		r := guardTextIn(t.value, cwd, depth+1, in.stream(), in.vars, in.names)
		res.raise(r.verdict, r.reason)
	}
	if !c.known {
		res.raise(guardAsk, "the shell takes options the guard cannot read")
	}
	if c.stdin || c.runsInput {
		guardStdinText(in, cwd, depth, res)
	}
}

func guardRm(args []shellToken, cwd string, viaXargs bool, res *guardResult) {
	vals := wordValues(args)
	var targets []shellToken
	// unresolved: some word may expand to a flag such as -rf. Only a word
	// that starts with an expansion or a dash can; "/tmp/a$b" cannot.
	unresolved := false
	afterDashes := false
	recursive := false
	for _, a := range args {
		if a.unresolved && guardMayBeFlag(a) {
			unresolved = true
		}
		if !afterDashes && a.value == "--" {
			afterDashes = true
			continue
		}
		if !afterDashes && strings.HasPrefix(a.value, "-") && a.value != "-" {
			continue
		}
		if a.value == "" && a.unresolved && !guardHomeRaw.MatchString(strings.Trim(a.raw, `"'`)) {
			continue // a bare expansion: a flag or a target, unknown
		}
		targets = append(targets, a)
	}
	recursive = hasRecursiveFlag(vals) || guardLongPrefix(vals, "--recursive")
	// One quoted expansion alone (rm "$f") is one word: it cannot be both a
	// flag and a target.
	if unresolved && len(args) == 1 && strings.HasPrefix(args[0].raw, `"`) {
		unresolved = false
	}
	worst := guardPathSafe
	// hit records a catastrophic target apart from its text: the text of
	// a word can be empty (rm -rf / ""), and the first one is named.
	hit, catastrophic := false, ""
	for _, t := range targets {
		switch guardClassifyPath(t, cwd) {
		case guardPathCatastrophic:
			if !hit {
				hit, catastrophic = true, t.raw
			}
		case guardPathOther:
			worst = guardPathOther
		}
	}
	if hit && (recursive || unresolved) {
		res.raise(guardDeny, "recursive delete of "+catastrophic+", a system or home directory")
		return
	}
	if viaXargs {
		res.raise(guardAsk, "rm under xargs deletes paths read from standard input")
		return
	}
	if !recursive && !unresolved {
		return
	}
	if !recursive && unresolved {
		// rm $OPTS file: the flags are unknown. A named safe target stays allowed.
		if len(targets) > 0 && worst == guardPathSafe {
			return
		}
		res.raise(guardAsk, "rm takes flags or targets from an expansion the guard cannot read")
		return
	}
	if len(targets) == 0 || worst != guardPathSafe || hit {
		res.raise(guardAsk, "recursive delete outside the build and temporary directories")
	}
}

// guardMayBeFlag reports whether an unresolved word could expand to an option.
func guardMayBeFlag(t shellToken) bool {
	raw := strings.TrimLeft(t.raw, `"'`)
	return raw == "" || raw[0] == '$' || raw[0] == '`' || raw[0] == '-'
}

// guardLongPrefix reports a GNU abbreviation of a long option: --r, --rec and
// --recursive=x all mean --recursive.
func guardLongPrefix(args []string, long string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if k := strings.IndexByte(a, '='); k >= 0 {
			a = a[:k]
		}
		if len(a) > 2 && strings.HasPrefix(long, a) {
			return true
		}
	}
	return false
}

func guardFind(args []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	vals := wordValues(args)
	var roots []shellToken
	for _, a := range args {
		if strings.HasPrefix(a.value, "-") || a.value == "(" || a.value == "!" {
			break
		}
		roots = append(roots, a)
	}
	rootCatastrophic := false
	for _, r := range roots {
		if guardClassifyPath(r, cwd) == guardPathCatastrophic {
			rootCatastrophic = true
		}
	}
	for i, a := range vals {
		switch a {
		case "-delete":
			if rootCatastrophic {
				res.raise(guardDeny, "find -delete under a system or home directory")
			} else {
				res.raise(guardAsk, "find -delete removes every match")
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			end := i + 1
			for end < len(vals) && vals[end] != ";" && vals[end] != "+" {
				end++
			}
			if end > i+1 && depth < guardMaxDepth {
				var inner guardResult
				exec := guardPipeIn{vars: in.vars, text: in.text, top: in.top, names: in.names}
				guardWords(args[i+1:end], cwd, depth+1, exec, &inner)
				// {} can be a file an earlier part of the text wrote:
				// find . -name x.sh -exec sh {} \;.
				for _, f := range in.names.found() {
					words := slices.Clone(args[i+1 : end])
					for k, w := range words {
						if strings.Contains(w.value, "{}") {
							words[k] = guardNamedWord(strings.ReplaceAll(w.value, "{}", f))
						}
					}
					guardWords(words, cwd, depth+1, exec, &inner)
				}
				if inner.verdict == guardAllow {
					continue
				}
				if rootCatastrophic && inner.verdict == guardAsk {
					res.raise(guardDeny, "find runs a destructive command under a system or home directory")
				} else {
					res.raise(inner.verdict, "find -exec: "+inner.reason)
				}
			}
		}
	}
}

// gitValueOpts are the git options, before the subcommand, that take the next
// word as their value.
var gitValueOpts = map[string]bool{
	"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
	"--namespace": true, "--super-prefix": true, "--config-env": true,
	"--attr-source": true,
}

// gitPushValueOpts are the options of the git push programs that take the
// next word as their value (send-pack --remote NAME).
var gitPushValueOpts = map[string]bool{
	"--repo": true, "-o": true, "--push-option": true, "--receive-pack": true,
	"--exec": true, "--remote": true,
}

// gitPushProgs are the git subcommands that update the refs of another
// repository: push, and send-pack and http-push, the plumbing push runs.
// guardGitPush and isGitForcePush read each the same way.
var gitPushProgs = map[string]bool{"push": true, "send-pack": true, "http-push": true}

var guardProtectedBranch = lazyRegexp(`^(main|master|trunk|production|release|release/.+)$`)

// guardGitFindings checks what a git call runs (readGitCall): the command
// texts, as any command text is checked, and each git command line, the
// first one (as written) with the branch a push without one sends.
func guardGitFindings(c gitCall, branch, cwd string, depth int, in guardPipeIn, res *guardResult) {
	guardRuns(c.runs, cwd, depth, in, res)
	guardRuns(c.aliasRuns, cwd, depth, in, res)
	for _, d := range c.dirs {
		res.raise(guardAsk, "git runs hooks or programs from a directory the command names ("+d+")")
	}
	if c.keyUnread {
		res.raise(guardAsk, "git is given a setting whose name the guard cannot read")
	}
	if c.aliasUnread {
		res.raise(guardAsk, "git runs an alias whose value or name the guard cannot read")
	}
	for k, argv := range c.readings {
		if k > 0 {
			branch = ""
		}
		guardGit(wordValues(argv), branch, res)
	}
}

func guardGit(args []string, branch string, res *guardResult) {
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			break
		}
		if gitValueOpts[a] {
			i++
		}
		i++
	}
	if i >= len(args) {
		return
	}
	sub, rest := args[i], args[i+1:]
	has := func(names ...string) bool {
		for _, a := range rest {
			for _, n := range names {
				if a == n {
					return true
				}
			}
		}
		return false
	}
	shortHas := func(letter rune) bool {
		for _, a := range rest {
			if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], letter) {
				return true
			}
		}
		return false
	}
	switch sub {
	case "push", "send-pack", "http-push":
		if i > 0 || sub != "push" {
			branch = "" // -C, --git-dir, -c: another repository or configuration
		}
		guardGitPush(sub, rest, branch, res)
	case "reset":
		if has("--hard") {
			res.raise(guardAsk, "git reset --hard discards uncommitted work")
		}
	case "clean":
		if has("--force") || shortHas('f') {
			res.raise(guardAsk, "git clean -f deletes untracked files")
		}
	case "branch":
		if shortHas('D') || ((has("--delete") || shortHas('d')) && has("--force")) {
			res.raise(guardAsk, "git branch -D deletes a branch that may hold unmerged work")
		}
	case "filter-repo", "filter-branch":
		res.raise(guardAsk, "git "+sub+" rewrites history")
	case "update-ref":
		if has("-d", "--delete") {
			res.raise(guardAsk, "git update-ref -d deletes a ref")
		}
	}
}

// guardGitPush judges a call of a git push program (gitPushProgs): sub is
// the program, rest the words after it. The rules are the same for each:
// force (--force, -f, --force-with-lease, a +refspec) to a protected branch
// is denied and to any other asks; a delete (:dst, --delete, -d, -D), a
// mirror, --all and --prune ask; a ref the guard cannot read asks, as it
// may force or delete. git push alone also asks for a push to a protected
// branch and for one that names no branch: send-pack and http-push are the
// plumbing push runs, given the refs to update, and without a ref they
// update only the branches both sides have, fast-forward only.
func guardGitPush(sub string, rest []string, branch string, res *guardResult) {
	plumbing := sub != "push"
	force := isGitForcePush(append([]string{sub}, rest...))
	wide, unread := false, false
	var pos []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--all" || a == "--mirror" || a == "--delete" || a == "--prune" || a == "-D" || shortClusterHas(a, "d", "o"):
			// -D: http-push deletes the ref without its checks.
			wide = true
		case a == "--stdin":
			// send-pack --stdin: more refs, from standard input.
			unread = true
		case gitPushValueOpts[a] || len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, 'o') == len(a)-1:
			// -o VALUE, also last in a cluster (-fo VALUE).
			i++
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	refspecs := []string{}
	if len(pos) > 1 {
		refspecs = pos[1:]
	}
	// A push that names no branch, or names HEAD, sends the checked-out
	// branch. When the guard read that branch it is judged like a written one.
	if branch != "" && len(pos) <= 1 {
		refspecs = []string{branch}
	}
	protected, unknown := false, len(refspecs) == 0 && !plumbing
	for _, r := range refspecs {
		if plumbing && (r == "" || strings.Contains(r, "$")) {
			unread = true // a +ref or :ref may hide in it; git push asks below
		}
		if branch != "" && (r == "HEAD" || r == "+HEAD") {
			r = strings.TrimSuffix(r, "HEAD") + branch
		}
		r = strings.TrimPrefix(r, "+")
		if strings.HasPrefix(r, ":") {
			wide = true // `:branch` deletes the remote branch
		}
		if k := strings.LastIndexByte(r, ':'); k >= 0 {
			r = r[k+1:]
		}
		r = strings.TrimPrefix(r, "refs/heads/")
		switch {
		case r == "" || r == "HEAD" || strings.HasPrefix(r, "refs/") || strings.ContainsAny(r, "$*"):
			unknown = true
		case guardProtectedBranch.MatchString(r):
			protected = true
		}
	}
	switch {
	case force && protected:
		res.raise(guardDeny, "force-push to a protected branch rewrites published history")
	case force:
		res.raise(guardAsk, "force-push rewrites the remote branch")
	case wide:
		res.raise(guardAsk, "the push deletes remote refs or pushes every ref")
	case unread:
		res.raise(guardAsk, "the push names a ref the guard cannot read, which may force or delete it")
	case plumbing:
	case protected:
		res.raise(guardAsk, "push to a protected branch")
	case unknown:
		res.raise(guardAsk, "the push does not name its branch, so the guard cannot tell whether it is protected")
	}
}

// guardPushBranchCmds are the git subcommands that may stand in the same
// command as a push whose branch the guard reads from the repository: none of
// them changes the checked-out branch or the directory.
var guardPushBranchCmds = map[string]bool{
	"add": true, "commit": true, "status": true, "diff": true, "log": true,
	"show": true, "fetch": true, "push": true,
}

// guardPushBranch returns the branch `git push` sends when it names none: the
// branch checked out in cwd. It returns "" unless the answer is certain
// enough to skip the question:
//
//   - every command in the text is plain `git <add|commit|status|diff|log|
//     show|fetch|push>` with no assignment, wrapper or global option, so
//     nothing in it changes directory, repository or branch;
//   - GIT_DIR and GIT_WORK_TREE are not set for the guard;
//   - HEAD names a branch, and neither that branch nor the upstream branch
//     configured for it is a protected one;
//   - no configuration file read (the repository's, ~/.gitconfig, the XDG
//     one) sets push.default to matching, a remote push refspec, or a mirror.
func guardPushBranch(toks []shellToken, cwd string) string {
	if cwd == "" || !filepath.IsAbs(cwd) || os.Getenv("GIT_DIR") != "" || os.Getenv("GIT_WORK_TREE") != "" {
		return ""
	}
	if len(redirectTargets(toks)) > 0 {
		return ""
	}
	sawPush, sawOther := false, false
	for _, seg := range guardSplit(toks) {
		words := commandWords(seg.toks)
		if len(words) == 0 {
			continue
		}
		if len(words) < 2 || words[0].unresolved || words[1].unresolved || words[0].value != "git" || !guardPushBranchCmds[words[1].value] {
			return ""
		}
		if words[1].value == "push" {
			sawPush = true
		} else {
			sawOther = true
		}
	}
	if !sawPush {
		return ""
	}
	gitDir := ""
	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		dot := filepath.Join(dir, ".git")
		if fi, err := os.Stat(dot); err == nil {
			if fi.IsDir() {
				gitDir = dot
			} else if b, err := guardReadGitFile(dot); err == nil {
				line := strings.TrimSpace(string(b))
				if !strings.HasPrefix(line, "gitdir:") || strings.Contains(line, "\n") {
					return ""
				}
				gitDir = strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
				if !filepath.IsAbs(gitDir) {
					gitDir = filepath.Join(dir, gitDir)
				}
			}
			break
		}
		if dir == filepath.Dir(dir) {
			return ""
		}
	}
	if gitDir == "" {
		return ""
	}
	head, err := guardReadGitFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(head))
	if !strings.HasPrefix(name, "ref: refs/heads/") {
		return ""
	}
	name = strings.TrimPrefix(name, "ref: refs/heads/")
	if name == "" || strings.ContainsAny(name, " \t\n$*:") || guardProtectedBranch.MatchString(name) {
		return ""
	}
	// A linked worktree keeps its configuration in the main repository.
	common := gitDir
	if b, err := guardReadGitFile(filepath.Join(gitDir, "commondir")); err == nil {
		c := strings.TrimSpace(string(b))
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		common = c
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	configs := []string{filepath.Join(common, "config"), filepath.Join(gitDir, "config.worktree")}
	if home, err := os.UserHomeDir(); err == nil {
		configs = append(configs, filepath.Join(home, ".gitconfig"), filepath.Join(home, ".config", "git", "config"))
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		configs = append(configs, filepath.Join(x, "git", "config"))
	}
	for _, c := range configs {
		b, err := guardReadGitFile(c)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !guardPushConfigPlain(string(b), name, sawOther) {
			return ""
		}
	}
	// A hook of an earlier command (post-commit, reference-transaction) can
	// move HEAD before the push runs.
	if sawOther {
		entries, _ := os.ReadDir(filepath.Join(common, "hooks"))
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".sample") {
				return ""
			}
		}
	}
	return name
}

// guardGitFileCap is the most bytes guardReadGitFile reads of one file of a
// repository: HEAD, a .git file and commondir hold one line, and a
// configuration file is short.
const guardGitFileCap = 1 << 20

// errGuardGitFile is the error of guardReadGitFile for a file it does not
// read: not a regular file, changed while opened, or longer than the cap.
var errGuardGitFile = errors.New("not a small regular file")

// guardReadGitFile reads a file of the repository the command runs in. The
// repository is the agent's, so the file can be a FIFO, which blocks an open
// for reading until a writer comes, or a link to /dev/zero or a huge file,
// which os.ReadFile reads until memory runs out. Only a regular file of at
// most guardGitFileCap bytes is read; it is opened without blocking.
func guardReadGitFile(p string) ([]byte, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > guardGitFileCap {
		return nil, errGuardGitFile
	}
	f, err := os.OpenFile(p, os.O_RDONLY|guardOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	open, err := f.Stat()
	if err != nil || !open.Mode().IsRegular() || !os.SameFile(fi, open) {
		return nil, errGuardGitFile
	}
	b, err := io.ReadAll(io.LimitReader(f, guardGitFileCap+1))
	if err != nil {
		return nil, err
	}
	if len(b) > guardGitFileCap {
		return nil, errGuardGitFile
	}
	return b, nil
}

var guardConfigSection = lazyRegexp(`^\[\s*([A-Za-z0-9-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]`)

// guardPushConfigPlain reports whether a git configuration text leaves a
// push of branch to its default: no include, no push.default other than
// simple or current, no remote push refspec or mirror, no pushRemote
// override, and no protected upstream for the branch. A section written in
// the old dotted form ([remote.origin]) is not read and gives false. With
// hooks true, a core.hooksPath setting gives false too.
func guardPushConfigPlain(text, branch string, hooks bool) bool {
	section, sub := "", ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			m := guardConfigSection.FindStringSubmatch(line)
			if m == nil {
				return false
			}
			section, sub = strings.ToLower(m[1]), m[2]
			if section == "include" || section == "includeif" {
				return false
			}
			line = strings.TrimSpace(line[len(m[0]):])
			if line == "" {
				continue
			}
		}
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.Trim(strings.TrimSpace(value), `"`)
		switch {
		case hooks && section == "core" && key == "hookspath":
			return false
		case section == "push" && key == "default":
			if value != "simple" && value != "current" {
				return false
			}
		case section == "remote" && (key == "push" || key == "mirror" || key == "pushurl"):
			return false
		case section == "remote" && key == "pushdefault":
			return false
		case section == "url" && key == "pushinsteadof":
			return false
		case section == "branch" && sub == branch && key == "pushremote":
			return false
		case section == "branch" && sub == branch && key == "merge":
			if guardProtectedBranch.MatchString(strings.TrimPrefix(value, "refs/heads/")) {
				return false
			}
		}
	}
	return true
}
