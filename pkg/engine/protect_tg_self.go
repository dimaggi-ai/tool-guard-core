package engine

import (
	"path"
	"path/filepath"
	"strings"
)

// tg's own subcommands write the files of the guard's install: the agent
// settings that hold the hook, its backup and state file, the policy, the
// audit log and the tg executable. No word of `tg unprotect claude -apply`
// or `tg upgrade` names one of those files, so the rules that read file
// effects from the words of a command (redirections, path operands, known
// writers) did not see the write. The rule here models tg as a program that
// writes the protected install: a tg command that changes the install is a
// write to a protected path, with the deny that `rm <settings.json>` gets.
// Like every protected-path rule it is active only when protected paths are
// configured (-protect-path, -protect-self, tg-proxy -protect-paths).
//
// What each subcommand writes (cmd/tg):
//
//   - protect with -apply: the settings file, its backup and state file, the
//     policy and the audit directory (runProtect). Without -apply it prints
//     the plan.
//   - unprotect with -apply: the settings file and the state file
//     (runUnprotect). Without -apply it prints the plan.
//   - upgrade: the tg executable and tg-proxy beside it (runUpgrade), unless
//     -check is set, which prints the versions.
//   - prune with -yes: a pruned copy of an audit log (pruneFile). Without
//     -yes it is a dry run.
//   - hook with -audit-log: appends to that audit log and creates the judge
//     key beside it (hook_audit.go, hook_judge.go).
//   - status, verify, lint, version, help, evaluate, simulate, coverage,
//     benchmark and export print to standard output only (export writes a
//     temporary snapshot that it removes; it has no output file flag).
//
// tg's flags are read as Go's flag package reads them: -name and --name are
// the same flag, a boolean flag is set by -name or -name=VALUE with any
// VALUE strconv.ParseBool reads as true, and the last occurrence wins. A
// word the check cannot read (a variable, a command substitution, a file
// name pattern) may be any flag, so it counts as the flag that makes the
// command write.

// tgSelfDetailPrefix starts the detail of a hit of this rule, so that
// explainShellReason gives its own sentence for it.
const tgSelfDetailPrefix = "\x01tg-self:"

// tgFalseValues are the values strconv.ParseBool reads as false. Any other
// value of a boolean flag is true or makes the call fail; both count as true.
var tgFalseValues = map[string]bool{"0": true, "f": true, "F": true, "false": true, "FALSE": true, "False": true}

// goRunValueFlags are the build flags of `go run` that take the next word as
// their value.
var goRunValueFlags = map[string]bool{
	"C": true, "p": true, "asmflags": true, "buildmode": true, "compiler": true,
	"covermode": true, "coverpkg": true, "exec": true, "gccgoflags": true,
	"gcflags": true, "installsuffix": true, "ldflags": true, "mod": true,
	"modfile": true, "overlay": true, "pgo": true, "pkgdir": true, "tags": true,
	"toolexec": true, "o": true,
}

// tgIdentity is what the check knows of the program of a command.
type tgIdentity int

const (
	tgOther   tgIdentity = iota // a program that is not tg, by its name
	tgKnown                     // tg: its name is tg or tg.exe, or go run of the tg package
	tgUnknown                   // the name is not known (a variable, a substitution, go run .)
)

// tgSelfSegmentWrites reports whether one command of a shell text runs a
// tg command that changes the guard's install. seg is the command as the
// tokenizer gives it, toks the whole command. Text the command runs in another way (env -S TEXT,
// parallel ::: TEXT, eval WORDS, find -exec sh -c TEXT) is checked as a
// command text with every protected-path rule. The text of a shell -c, a
// substitution and a shell reading standard input is checked by
// shellTokensTouchProtected and its callers.
func tgSelfSegmentWrites(toks, seg []shellToken, prefixes []string, depth int, bases []string) (bool, string) {
	all := commandWords(seg)
	stripped, viaXargs := stripCommandPrefixXargs(all)
	// env -S TEXT and env --split-string=TEXT split TEXT into words and run
	// them, with the words after TEXT added: the strip above reads TEXT as
	// the value of an option.
	if text, ok := envSplitText(all[:len(all)-len(stripped)], stripped); ok {
		if depth >= maxShellSubstDepth {
			return true, shortRaw(text)
		}
		if hit, target := shellTouchesProtectedRec(text, prefixes, depth+1, bases, nil); hit {
			return true, target
		}
	}
	words := expandBraceWords(stripped)
	if len(words) == 0 {
		return false, ""
	}
	// parallel ::: A B runs each of A and B as a command.
	if !words[0].unresolved && filepath.Base(words[0].value) == "parallel" {
		for i, w := range words {
			if !strings.HasPrefix(w.value, ":::") {
				continue
			}
			for _, cmd := range words[i+1:] {
				if strings.HasPrefix(cmd.value, ":::") {
					continue
				}
				if depth >= maxShellSubstDepth {
					return true, shortRaw(cmd.raw)
				}
				if hit, target := shellCommandArgTouchesProtected(cmd, prefixes, depth+1, bases); hit {
					return true, target
				}
			}
			break
		}
	}
	if hit, target := tgRunWrites(words, viaXargs, false, prefixes, depth, bases); hit {
		return true, target
	}
	// source and . run a file as shell text: a process substitution or the
	// standard input (source <(echo TEXT), . /dev/stdin <<< TEXT) is read
	// as the text of a shell that reads standard input is.
	if !words[0].unresolved && (words[0].value == "source" || words[0].value == ".") {
		for _, t := range toks {
			if t.kind == tokRedirRead || (t.kind == tokSep && strings.Contains(t.value, "|")) {
				if hit, target := stdinShellTouchesProtected(toks, prefixes, depth, bases); hit {
					return true, target
				}
				break
			}
		}
	}
	// find -exec, -execdir, -ok and -okdir run the words up to ";" or "+".
	if !words[0].unresolved {
		if prog := filepath.Base(words[0].value); prog == "find" || prog == "bfs" {
			for i := 1; i < len(words); i++ {
				switch words[i].value {
				case "-exec", "-execdir", "-ok", "-okdir":
				default:
					continue
				}
				end := i + 1
				for end < len(words) && words[end].value != ";" && words[end].value != "+" {
					end++
				}
				inner, innerXargs := stripCommandPrefixXargs(words[i+1 : end])
				if hit, target := tgRunWrites(inner, innerXargs, true, prefixes, depth, bases); hit {
					return true, target
				}
				i = end
			}
		}
	}
	return false, ""
}

// tgRunWrites checks the words of one command, its wrappers removed: a tg
// command that changes the install, and the text that eval runs. With
// shells set, the text of a shell -c is checked too; for a command of the
// shell text itself shellTokensTouchProtected checks it.
func tgRunWrites(words []shellToken, viaXargs, shells bool, prefixes []string, depth int, bases []string) (bool, string) {
	if tgCommandWrites(words, viaXargs) {
		return true, tgSelfDetail(words)
	}
	if len(words) < 2 || words[0].unresolved {
		return false, ""
	}
	prog := filepath.Base(words[0].value)
	if prog == "eval" {
		parts := make([]string, 0, len(words)-1)
		for _, w := range words[1:] {
			parts = append(parts, w.marked)
		}
		if depth >= maxShellSubstDepth {
			return true, shortRaw(strings.Join(parts, " "))
		}
		return shellTouchesProtectedRec(strings.Join(parts, " "), prefixes, depth+1, bases, nil)
	}
	if shells && isShellInterpreter(prog) {
		for _, arg := range parseShellCall(prog, words[1:]).writeCheckTexts() {
			if depth >= maxShellSubstDepth {
				return true, shortRaw(arg.raw)
			}
			if hit, target := shellCommandArgTouchesProtected(arg, prefixes, depth+1, bases); hit {
				return true, target
			}
		}
	}
	return false, ""
}

// tgSelfDetail is the detail of a hit: the words of the tg command.
func tgSelfDetail(words []shellToken) string {
	raws := make([]string, 0, len(words))
	for _, w := range words {
		raws = append(raws, w.raw)
	}
	return tgSelfDetailPrefix + strings.Join(raws, " ")
}

// tgCommandWrites reports whether the words of one command (its wrappers
// removed) run tg with a subcommand that changes the guard's install.
// viaXargs is set when xargs or parallel give the command more words from
// standard input.
func tgCommandWrites(words []shellToken, viaXargs bool) bool {
	if len(words) == 0 {
		return false
	}
	w0 := words[0]
	if w0.unresolved || tgPatternWord(w0) {
		// $(which tg), "$TG", $T: the program is not known.
		return tgArgsWrite(tgUnknown, words[1:], viaXargs)
	}
	name := tgBaseName(w0.value)
	switch {
	case strings.EqualFold(name, "tg") || strings.EqualFold(name, "tg.exe"):
		return tgArgsWrite(tgKnown, words[1:], viaXargs)
	case (name == "go" || strings.EqualFold(name, "go.exe")) && len(words) > 1 && words[1].value == "run":
		return goRunTGWrites(words[2:], viaXargs)
	case readOnlyProgs[name] || isShellInterpreter(name):
		// echo and printf print the words; a shell runs a text that is
		// checked as a command of its own.
		return false
	}
	return tgArgsWrite(tgOther, words[1:], viaXargs)
}

// goRunTGWrites reads the words after `go run`: build flags, the package
// (or a list of .go files), then the arguments of the program. Each word
// that can be the package is tried, so a build flag whose value the check
// does not know cannot hide the package.
func goRunTGWrites(words []shellToken, viaXargs bool) bool {
	valueNext := false
	for j := 0; j < len(words); j++ {
		w := words[j]
		if !valueNext && !w.unresolved && strings.HasPrefix(w.value, "-") {
			name := strings.TrimLeft(w.value, "-")
			valueNext = !strings.Contains(name, "=") && goRunValueFlags[name]
			continue
		}
		isValue := valueNext
		valueNext = false
		id, args := goRunPackage(words[j:])
		if tgArgsWrite(id, args, viaXargs) {
			return true
		}
		if !isValue {
			// The package: the words after it are the program's.
			return false
		}
	}
	return false
}

// goRunPackage returns what the package that starts words is, and the
// arguments of the program after it.
func goRunPackage(words []shellToken) (tgIdentity, []shellToken) {
	w := words[0]
	if w.unresolved {
		return tgUnknown, words[1:]
	}
	if strings.HasSuffix(w.value, ".go") {
		k := 1
		for k < len(words) && !words[k].unresolved && strings.HasSuffix(words[k].value, ".go") {
			k++
		}
		dir := filepath.Dir(filepath.ToSlash(w.value))
		switch {
		case dir == "." || dir == "" || strings.ContainsAny(dir, "*?["):
			return tgUnknown, words[k:]
		case strings.EqualFold(tgBaseName(dir), "tg"):
			return tgKnown, words[k:]
		}
		return tgOther, words[k:]
	}
	pkg := w.value
	if at := strings.Index(pkg, "@"); at >= 0 {
		pkg = pkg[:at]
	}
	pkg = strings.TrimRight(pkg, `/\`)
	base := tgBaseName(pkg)
	switch {
	case pkg == "" || base == "." || base == ".." || tgPatternWord(w):
		return tgUnknown, words[1:]
	case strings.EqualFold(base, "tg"):
		return tgKnown, words[1:]
	}
	return tgOther, words[1:]
}

// tgArgsWrite reports whether a program of identity id, run with args, is
// a tg command that changes the guard's install.
//
// For tg itself a subcommand that cannot be read counts as one that writes.
// For a program whose name is not known, the subcommand must be one that can
// write: `$CC $CFLAGS` is not read as tg. For any other program only tg's
// own command line counts: protect or unprotect, the target claude, and
// -apply. That catches a tg copied or built under another name, and no other
// program has that command line.
func tgArgsWrite(id tgIdentity, args []shellToken, viaXargs bool) bool {
	if len(args) == 0 {
		return id == tgKnown && viaXargs
	}
	verb := args[0]
	if verb.unresolved || tgPatternWord(verb) {
		return id == tgKnown
	}
	rest := args[1:]
	if id == tgOther {
		if verb.value != "protect" && verb.value != "unprotect" {
			return false
		}
		if len(rest) == 0 || rest[0].unresolved || !strings.EqualFold(rest[0].value, "claude") {
			return false
		}
		return viaXargs || tgBoolFlagCould(rest[1:], "apply")
	}
	switch verb.value {
	case "protect", "unprotect":
		return viaXargs || tgBoolFlagCould(rest, "apply")
	case "prune":
		return viaXargs || tgBoolFlagCould(rest, "yes")
	case "hook":
		return viaXargs || tgFlagPresent(rest, "audit-log")
	case "upgrade":
		return viaXargs || !tgUpgradeCheckOnly(rest)
	}
	// Words from standard input can change what tg runs: xargs -I replaces
	// a word, and each adds words at the end.
	return id == tgKnown && viaXargs
}

// tgBoolFlagCould reports whether the boolean flag name can be true after
// tg's flag parsing of args.
func tgBoolFlagCould(args []shellToken, name string) bool {
	for _, w := range args {
		if tgWordCouldBeFlag(w, name) {
			return true
		}
		if w.unresolved || tgPatternWord(w) {
			continue
		}
		n, val, hasValue := tgSplitFlag(w.value)
		if n != name {
			continue
		}
		if !hasValue || !tgFalseValues[val] {
			return true
		}
	}
	return false
}

// tgFlagPresent reports whether the flag name can be among args.
func tgFlagPresent(args []shellToken, name string) bool {
	for _, w := range args {
		if tgWordCouldBeFlag(w, name) {
			return true
		}
		if w.unresolved || tgPatternWord(w) {
			continue
		}
		if n, _, _ := tgSplitFlag(w.value); n == name {
			return true
		}
	}
	return false
}

// tgUpgradeCheckOnly reports whether tg upgrade with args only reports the
// versions: the last -check is true, and no word can be another -check.
// Parsing that ends before a -check (a word that is not a flag, or "--")
// makes tg upgrade stop with an error before it downloads anything.
func tgUpgradeCheckOnly(args []shellToken) bool {
	check := false
	for _, w := range args {
		if tgWordCouldBeFlag(w, "check") {
			return false
		}
		if w.unresolved || tgPatternWord(w) {
			continue
		}
		if n, val, hasValue := tgSplitFlag(w.value); n == "check" {
			check = !hasValue || val == "1" || val == "t" || val == "T" || val == "true" || val == "TRUE" || val == "True"
		}
	}
	return check
}

// tgWordCouldBeFlag reports whether a word the check cannot read in full
// (an expansion, a file name pattern) can be the flag name, with or
// without a value.
func tgWordCouldBeFlag(w shellToken, name string) bool {
	forms := []string{"-" + name, "--" + name}
	if w.unresolved {
		prefix := w.marked
		if i := strings.IndexRune(prefix, shellUnresolvedMark); i >= 0 {
			prefix = prefix[:i]
		}
		for _, f := range forms {
			if strings.HasPrefix(f, prefix) || strings.HasPrefix(prefix, f+"=") {
				return true
			}
		}
		return false
	}
	if !tgPatternWord(w) {
		return false
	}
	if strings.Contains(w.value, "(") {
		// A zsh or extended pattern (-(apply|x), -@(apply)) is not read.
		return true
	}
	for _, f := range forms {
		for _, cand := range []string{f, f + "=1"} {
			if m, err := path.Match(w.value, cand); err != nil || m {
				return true
			}
		}
	}
	return false
}

// tgPatternWord reports whether a word holds a file name pattern, which the
// shell can turn into another word (a file named -apply matches -app*).
func tgPatternWord(w shellToken) bool {
	return strings.ContainsAny(w.value, "*?[") && strings.ContainsAny(w.raw, "*?[")
}

// tgSplitFlag splits -name, --name, -name=value and --name=value. A word
// that is not a flag gives an empty name.
func tgSplitFlag(word string) (name, value string, hasValue bool) {
	switch {
	case strings.HasPrefix(word, "--"):
		word = word[2:]
	case strings.HasPrefix(word, "-"):
		word = word[1:]
	default:
		return "", "", false
	}
	if word == "" || word[0] == '-' || word[0] == '=' {
		return "", "", false
	}
	name, value, hasValue = strings.Cut(word, "=")
	return name, value, hasValue
}

// tgBaseName is the last element of a path with / or \ separators.
func tgBaseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// envSplitText returns the text that env -S (--split-string) runs: the value
// of the option, followed by the words of the command after it. prefix are
// the wrapper words before the command, rest the command.
func envSplitText(prefix, rest []shellToken) (string, bool) {
	for i := 0; i < len(prefix); i++ {
		if prefix[i].unresolved || tgBaseName(prefix[i].value) != "env" {
			continue
		}
		for j := i + 1; j < len(prefix); j++ {
			v := prefix[j].value
			var text string
			found := false
			switch {
			case v == "--":
				j = len(prefix)
				continue
			case v == "--split-string" || v == "-S":
				if j+1 < len(prefix) {
					text, found = prefix[j+1].marked, true
				}
			case strings.HasPrefix(v, "--split-string="):
				text, found = strings.TrimPrefix(prefix[j].marked, "--split-string="), true
			case strings.HasPrefix(v, "-") && !strings.HasPrefix(v, "--"):
				// A bundle of short options that ends in S (-iS TEXT)
				// or holds the text after it (-STEXT).
				m := prefix[j].marked
				if k := strings.IndexByte(m, 'S'); k > 0 {
					if k == len(m)-1 {
						if j+1 < len(prefix) {
							text, found = prefix[j+1].marked, true
						}
					} else {
						text, found = m[k+1:], true
					}
				}
			}
			if !found {
				continue
			}
			parts := []string{text}
			for _, w := range rest {
				parts = append(parts, w.marked)
			}
			return strings.Join(parts, " "), true
		}
	}
	return "", false
}
