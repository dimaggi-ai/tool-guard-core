package engine

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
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
// at run time (a variable that holds the program name, a script file written
// earlier and run later, an alias) is not visible here. An unresolved program
// name asks; the rest is out of reach of any reader of command text.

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

var guardHomeRaw = regexp.MustCompile(`^\$(HOME|\{HOME\})(/\*?)?$`)
var guardHomeChildRaw = regexp.MustCompile(`^\$(HOME|\{HOME\})/([^$` + "`" + `]+)$`)
var guardUserHome = regexp.MustCompile(`^/(home|Users)/[^/]+$`)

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

// guardSegment is one simple command with the operator that came before it.
type guardSegment struct {
	toks  []shellToken
	piped bool // the previous operator was | or |&
	// procSubst: the segment is the body of a <( … ) written after a shell,
	// eval or source command.
	procSubst bool
}

func guardSplit(toks []shellToken) []guardSegment {
	var segs []guardSegment
	var cur []shellToken
	piped, nextPiped := false, false
	afterRead := false // the last non-separator token was an input redirection
	procSubst, nextProcSubst := false, false
	lastWasShell := false
	flush := func() {
		if len(cur) > 0 {
			segs = append(segs, guardSegment{toks: cur, piped: piped, procSubst: procSubst})
			lastWasShell = guardRunsText(cur)
		}
		cur = nil
		piped, procSubst = nextPiped, nextProcSubst
		nextPiped, nextProcSubst = false, false
	}
	for _, t := range toks {
		if t.kind == tokSep {
			nextPiped = t.value == "|" || t.value == "|&"
			runsText := lastWasShell
			if len(cur) > 0 {
				runsText = guardRunsText(cur)
			}
			nextProcSubst = t.value == "(" && afterRead && runsText
			flush()
			afterRead = false
			continue
		}
		afterRead = t.kind == tokRedirRead
		cur = append(cur, t)
	}
	flush()
	return segs
}

// guardRunsText reports whether the segment's program runs text it is given:
// a shell, eval, or source.
func guardRunsText(seg []shellToken) bool {
	words := stripLeadingAssignments(commandWords(seg))
	vals, _ := unwrapShellWrappers(wordValues(words))
	if len(vals) == 0 {
		return false
	}
	prog := filepath.Base(vals[0])
	return guardShells[prog] || prog == "eval" || prog == "source" || prog == "."
}

var guardDiskDeviceRe = regexp.MustCompile(`^/dev/(r?disk[0-9]|sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]|mmcblk[0-9]|dm-[0-9]|md[0-9]|loop[0-9]|mapper/|k?mem$|port$)`)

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

func guardCommand(cmd, cwd string, depth int) guardResult {
	var res guardResult
	if depth > guardMaxDepth {
		res.raise(guardAsk, "the command nests more shells than the guard reads")
		return res
	}
	toks := tokenizeShell(cmd)
	for _, t := range redirectTargets(toks) {
		if !t.unresolved && guardDiskDevice(t.value) {
			res.raise(guardDeny, "the command redirects output to the disk or memory device "+t.value)
		}
	}
	branch := ""
	if depth == 0 {
		branch = guardPushBranch(toks, cwd)
	}
	fetched := false // an earlier command of this pipeline downloads or decodes
	// literal is the text a pipeline carries when it is exactly one echo or
	// printf of words the guard can read: `echo 'make test' | sh`.
	literal, hasLiteral := "", false
	for _, seg := range guardSplit(toks) {
		if !seg.piped {
			fetched, hasLiteral = false, false
		}
		words := stripLeadingAssignments(commandWords(seg.toks))
		if len(words) == 0 {
			continue
		}
		in := guardPipeIn{piped: seg.piped, fetched: fetched, literal: literal, hasLiteral: hasLiteral && seg.piped, branch: branch}
		guardWords(words, cwd, depth, in, &res)
		literal, hasLiteral = guardEchoText(words, seg.piped)
		if seg.procSubst && guardFetchesOrDecodes(words) {
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
		}
		if guardFetchesOrDecodes(words) {
			fetched = true
		}
	}
	for _, sub := range extractCommandSubsts(cmd) {
		if strings.TrimSpace(sub) == "" {
			continue
		}
		r := guardCommand(sub, cwd, depth+1)
		res.raise(r.verdict, r.reason)
	}
	return res
}

// guardUnwrap removes command wrappers and reports whether xargs was one of
// them: the arguments of a command under xargs come from standard input.
func guardUnwrap(words []shellToken) (rest []shellToken, viaXargs bool) {
	vals := wordValues(words)
	stripped, _ := unwrapShellWrappers(vals)
	cut := len(vals) - len(stripped)
	for _, v := range vals[:cut] {
		if filepath.Base(v) == "xargs" {
			viaXargs = true
		}
	}
	return words[cut:], viaXargs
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
	return false
}

// guardTextFetches reports whether a command text, or a substitution inside
// it, downloads or decodes.
func guardTextFetches(text string, depth int) bool {
	if depth > guardMaxDepth {
		return true
	}
	for _, seg := range guardSplit(tokenizeShell(text)) {
		if guardFetchesOrDecodes(stripLeadingAssignments(commandWords(seg.toks))) {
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

func guardArgsFetch(args []shellToken) bool {
	for _, a := range args {
		for _, sub := range extractCommandSubsts(a.raw) {
			if guardTextFetches(sub, 0) {
				return true
			}
		}
	}
	return false
}

// guardPipeIn describes what a command's standard input carries.
type guardPipeIn struct {
	piped, fetched bool
	literal        string
	hasLiteral     bool
	// branch is the checked-out branch a push without a branch name sends,
	// when the guard could read it (guardPushBranch). Empty otherwise.
	branch string
}

// guardEchoText returns the words of an echo or printf that starts a
// pipeline, when every word is readable.
func guardEchoText(words []shellToken, piped bool) (string, bool) {
	if piped || len(words) == 0 {
		return "", false
	}
	prog := words[0].value
	if prog != "echo" && prog != "printf" {
		return "", false
	}
	var parts []string
	for _, w := range words[1:] {
		if w.unresolved {
			return "", false
		}
		if prog == "echo" && (w.value == "-n" || w.value == "-e" || w.value == "-E") {
			continue
		}
		parts = append(parts, w.value)
	}
	return strings.Join(parts, " "), true
}

func guardWords(words []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	piped, fetched := in.piped, in.fetched
	rest, viaXargs := guardUnwrap(words)
	if len(rest) == 0 {
		return
	}
	if rest[0].value == "" {
		if rest[0].unresolved {
			res.raise(guardAsk, "the program name comes from an expansion the guard cannot read")
		}
		return
	}
	prog := filepath.Base(rest[0].value)
	args := rest[1:]
	vals := wordValues(args)

	switch {
	case guardShells[prog]:
		guardShell(args, cwd, depth, in, res)
	case prog == "eval":
		if guardArgsFetch(args) {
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
		r := guardCommand(text, cwd, depth+1)
		res.raise(r.verdict, r.reason)
	case prog == "source" || prog == ".":
		if guardArgsFetch(args) {
			res.raise(guardDeny, "the command sources text that a download or a decoder produces")
		}
	case guardInterpreters[prog] || strings.HasPrefix(prog, "python3."):
		if piped && fetched && guardReadsStdin(vals) {
			res.raise(guardDeny, "the command pipes downloaded or decoded text into "+prog)
		}
	case prog == "rm":
		guardRm(args, cwd, viaXargs, res)
	case prog == "find":
		guardFind(args, cwd, depth, res)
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
	case prog == "git":
		guardGit(vals, in.branch, res)
	default:
		if isMutatingProg(prog, wordValues(rest)) && guardArgsNameDisk(vals) {
			res.raise(guardDeny, prog+" writes to a disk or memory device")
		}
	}
}

// guardReadsStdin: an interpreter with no script argument, or with "-", reads
// its program from standard input.
func guardReadsStdin(args []string) bool {
	for _, a := range args {
		if a == "-" {
			return true
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if a == "-c" || a == "-e" {
			return false
		}
	}
	return true
}

func guardShell(args []shellToken, cwd string, depth int, in guardPipeIn, res *guardResult) {
	piped, fetched := in.piped, in.fetched
	for i, a := range args {
		v := a.value
		if v == "--" {
			break
		}
		if !strings.HasPrefix(v, "-") || strings.HasPrefix(v, "--") {
			if strings.HasPrefix(v, "--") {
				continue
			}
			return // a script file: nothing to read here
		}
		if !strings.ContainsRune(v, 'c') {
			continue
		}
		if i+1 >= len(args) {
			return
		}
		script := args[i+1]
		if guardArgsFetch([]shellToken{script}) {
			res.raise(guardDeny, "the command runs text that a download or a decoder produces")
			return
		}
		if strings.TrimSpace(script.value) == "" {
			res.raise(guardAsk, "the shell runs text the guard cannot read")
			return
		}
		r := guardCommand(script.value, cwd, depth+1)
		res.raise(r.verdict, r.reason)
		return
	}
	// No -c and no script file: the shell reads standard input.
	if piped && fetched {
		res.raise(guardDeny, "the command pipes downloaded or decoded text into a shell")
	} else if piped && in.hasLiteral {
		r := guardCommand(in.literal, cwd, depth+1)
		res.raise(r.verdict, r.reason)
	} else if piped {
		res.raise(guardAsk, "the command pipes text into a shell")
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
	catastrophic := ""
	for _, t := range targets {
		switch guardClassifyPath(t, cwd) {
		case guardPathCatastrophic:
			catastrophic = t.raw
		case guardPathOther:
			worst = guardPathOther
		}
	}
	if catastrophic != "" && (recursive || unresolved) {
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
	if len(targets) == 0 || worst != guardPathSafe || catastrophic != "" {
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

func guardFind(args []shellToken, cwd string, depth int, res *guardResult) {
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
				guardWords(args[i+1:end], cwd, depth+1, guardPipeIn{}, &inner)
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
	"--exec-path": true,
}

var gitPushValueOpts = map[string]bool{
	"--repo": true, "-o": true, "--push-option": true, "--receive-pack": true,
	"--exec": true,
}

var guardProtectedBranch = regexp.MustCompile(`^(main|master|trunk|production|release|release/.+)$`)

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
	case "push":
		if i > 0 {
			branch = "" // -C, --git-dir, -c: another repository or configuration
		}
		guardGitPush(rest, branch, res)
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

func guardGitPush(rest []string, branch string, res *guardResult) {
	force := isGitForcePush(append([]string{"push"}, rest...))
	wide := false
	var pos []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--all" || a == "--mirror" || a == "--delete" || a == "-d" || a == "--prune":
			wide = true
		case gitPushValueOpts[a]:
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
	protected, unknown := false, len(refspecs) == 0
	for _, r := range refspecs {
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
			} else if b, err := os.ReadFile(dot); err == nil {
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
	head, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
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
	if b, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		c := strings.TrimSpace(string(b))
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		common = c
	}
	configs := []string{filepath.Join(common, "config"), filepath.Join(gitDir, "config.worktree")}
	if home, err := os.UserHomeDir(); err == nil {
		configs = append(configs, filepath.Join(home, ".gitconfig"), filepath.Join(home, ".config", "git", "config"))
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		configs = append(configs, filepath.Join(x, "git", "config"))
	}
	for _, c := range configs {
		b, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		if !guardPushConfigPlain(string(b), name, sawOther) {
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

var guardConfigSection = regexp.MustCompile(`^\[\s*([A-Za-z0-9-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]`)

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
