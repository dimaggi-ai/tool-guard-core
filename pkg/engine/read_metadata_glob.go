package engine

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The read rule treats a glob word as naming every path it can match, so
// `echo *` and `du -sh *` in $HOME were denied as reads of ~/.ssh and the
// other credential stores. metadataGlobText removes that reach for the
// programs below, which print names, sizes or text and never a file's
// content: a bare glob word (every part only * and ?, as in *, */*, ./*)
// passed to them is not a read. Every credential store of
// coding_agent_reads.yaml starts with a dot, which a bare glob does not
// match unless the shell sets dotglob; even then these programs show
// names, not content. Literal words stay: `ls ~/.ssh` and `echo ~/.netrc`
// are still read as naming the path.

// metadataGlobProgs are the programs whose bare glob operands
// metadataGlobText drops, with a check of their options.
var metadataGlobProgs = map[string]func(args []string) bool{
	"echo":   func([]string) bool { return true },
	"printf": printfArgsOK,
	"ls":     lsArgsOK,
	"du":     duArgsOK,
	"stat":   statArgsOK,
}

// metadataPipeFilters are programs that may stand in the same command when
// they have no file operand: they read standard input only.
var metadataPipeFilters = map[string]string{
	// program: the letters its short options may use.
	"head": "nqv0123456789", "tail": "nqv0123456789", "wc": "lcwmL",
	"sort": "hrnufbdgiMVsk0123456789", "uniq": "cdui",
}

var (
	bareGlobRe    = lazyRegexp(`^(\./)?[*?]+(/[*?]+)*/?$`)
	shortBundleRe = lazyRegexp(`^-[A-Za-z0-9]+$`)
	numberWordRe  = lazyRegexp(`^[0-9]+$`)
)

// metadataGlobText returns cmd for the read-mention checks: unchanged,
// unless every simple command of it is a program of metadataGlobProgs with
// options it accepts or a filter of metadataPipeFilters with no operand,
// joined by ;, &&, ||, | or &, with no redirection, expansion,
// substitution, group or escape (< > $ ` ( ) { } \ or a line break). Then
// the bare glob words are dropped, a program whose operands were all bare
// globs is dropped with them, and the text of what is left is returned
// ("" when nothing is left).
func metadataGlobText(cmd string) string {
	text, _ := metadataGlobNarrow(cmd)
	return text
}

// metadataGlobNarrow is metadataGlobText that also returns the number of
// path parts of the deepest dropped glob word (2 for */*), 0 when none was
// dropped.
func metadataGlobNarrow(cmd string) (string, int) {
	// The tokenizer drops a # comment, so the text could not be rebuilt
	// from the words: it is kept whole.
	if strings.ContainsAny(cmd, "<>$`(){}\\\n\r#") {
		return cmd, 0
	}
	toks := tokenizeShellZsh(cmd)
	for _, t := range toks {
		if t.kind != tokWord && t.kind != tokSep {
			return cmd, 0
		}
	}
	var kept []string
	dropped, depth := false, 0
	for _, seg := range splitShellSegments(toks) {
		words := commandWords(seg)
		if len(words) == 0 || len(words) != len(seg) {
			return cmd, 0
		}
		prog := words[0]
		if prog.unresolved || prog.raw != prog.value {
			return cmd, 0
		}
		args := make([]string, 0, len(words)-1)
		for _, w := range words[1:] {
			if w.unresolved {
				return cmd, 0
			}
			args = append(args, w.value)
		}
		if letters, ok := metadataPipeFilters[prog.value]; ok {
			if !filterArgsOK(prog.value, letters, args) {
				return cmd, 0
			}
			// The filter is kept as it is: a number word can be a file
			// operand (sort 5, head 5), which is then read for names.
			raws := make([]string, 0, len(words))
			for _, w := range words {
				raws = append(raws, w.raw)
			}
			kept = append(kept, strings.Join(raws, " "))
			continue
		}
		argsOK, ok := metadataGlobProgs[prog.value]
		if !ok || !argsOK(args) {
			return cmd, 0
		}
		var rest []string
		globs, operands := 0, 0
		values := optionValues(prog.value, args)
		for i, w := range words[1:] {
			// du -d N and stat -c FORMAT: the value is not a path, and a
			// value that looks like a glob is not one either.
			if values[i] {
				rest = append(rest, w.raw)
				continue
			}
			// A ** part is a walk of any depth in zsh (and in bash with
			// globstar): the word is kept.
			if bareGlobRe.MatchString(w.value) && !strings.Contains(w.value, "**") {
				globs++
				if n := globParts(w.value); n > depth {
					depth = n
				}
				continue
			}
			if !strings.HasPrefix(w.value, "-") {
				operands++
			}
			rest = append(rest, w.raw)
		}
		if globs == 0 || operands > 0 {
			kept = append(kept, strings.Join(append([]string{prog.raw}, rest...), " "))
		} else if len(rest) > 0 {
			// Every operand was a bare glob. The options and their
			// values are still read for names (ls --color=~/.ssh/x), as
			// words of echo, which reads no file and walks no tree.
			kept = append(kept, "echo "+strings.Join(rest, " "))
		}
		dropped = dropped || globs > 0
	}
	if !dropped {
		return cmd, 0
	}
	return strings.Join(kept, " ; "), depth
}

// globParts returns the number of path parts of a bare glob word: 1 for *,
// ./* and */, 2 for */*.
func globParts(w string) int {
	w = strings.Trim(strings.TrimPrefix(w, "./"), "/")
	return strings.Count(w, "/") + 1
}

// Limits of metadataGlobAt's walk of the working directory. Past either
// one the glob words are kept, as before the narrowing.
const (
	globWalkMaxEntries = 20000
	globWalkBudget     = 2 * time.Second
)

// metadataGlobAt is metadataGlobText for a command that runs in dirs. A
// bare glob can match a symbolic link to a protected directory (lnk ->
// ~/.ssh), and ls, du and stat then show what is inside it, as ls lnk
// does. So the glob words are kept when an entry they can match, down to
// the depth of the deepest one, is protected or is a link into a protected
// path. A protected path that holds the working directory itself is not
// counted: ls * inside ~/.ssh shows what plain ls shows there.
func metadataGlobAt(cmd string, prefixes, dirs []string) string {
	text, depth := metadataGlobNarrow(cmd)
	if depth == 0 {
		return text
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	deadline := time.Now().Add(globWalkBudget)
	entries := 0
	for _, d := range dirs {
		if d == "" {
			d = "."
		}
		real, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		if real, err = filepath.Abs(real); err != nil {
			return cmd
		}
		var outside []string
		for _, p := range prefixes {
			if !matchProtected(real, p) {
				outside = append(outside, p)
			}
		}
		if globWalkReaches(real, outside, depth, deadline, &entries) {
			return cmd
		}
	}
	return text
}

// globWalkReaches reports whether an entry that a bare glob of depth parts
// can match below dir (a name that does not start with a dot) is a
// protected path or a link into one. Running out of the entry or time
// limit counts as a match.
func globWalkReaches(dir string, prefixes []string, depth int, deadline time.Time, entries *int) bool {
	list, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range list {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		*entries++
		if *entries > globWalkMaxEntries || time.Now().After(deadline) {
			return true
		}
		p := filepath.Join(dir, e.Name())
		isDir := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				continue
			}
			p = target
			if fi, err := os.Stat(p); err == nil {
				isDir = fi.IsDir()
			}
		}
		for _, pref := range prefixes {
			if matchProtected(p, pref) {
				return true
			}
		}
		if isDir && depth > 1 && globWalkReaches(p, prefixes, depth-1, deadline, entries) {
			return true
		}
	}
	return false
}

// optionValues marks the words of args that are the value of the option
// before them: du -d N (also in a bundle, -hd N) and stat -c FORMAT. A
// value is never itself an option (stat -c -c F: the second -c is the
// format, F an operand).
func optionValues(prog string, args []string) []bool {
	values := make([]bool, len(args))
	for i := 0; i < len(args)-1; i++ {
		a := args[i]
		takes := false
		switch prog {
		case "du":
			takes = strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "d")
		case "stat":
			takes = a == "-c"
		}
		if takes {
			values[i+1] = true
			i++
		}
	}
	return values
}

// filterArgsOK reports whether a filter has only short options of its
// letters and the numbers they take (head -n 20, sort -k2): no file
// operand and no long option such as --files0-from.
func filterArgsOK(prog, letters string, args []string) bool {
	for _, a := range args {
		if numberWordRe.MatchString(a) && prog != "wc" && prog != "uniq" {
			continue
		}
		if !shortBundleRe.MatchString(a) {
			return false
		}
		for _, c := range a[1:] {
			if !strings.ContainsRune(letters, c) {
				return false
			}
		}
	}
	return true
}

// printfArgsOK refuses printf -v, which sets a shell variable.
func printfArgsOK(args []string) bool {
	for _, a := range args {
		if a == "--" || !strings.HasPrefix(a, "-") {
			return true
		}
		if strings.Contains(a, "v") {
			return false
		}
	}
	return true
}

// lsLongOptions are the ls long options metadataGlobText accepts. Any
// other one is refused, because GNU ls accepts a prefix of a long option
// (--rec is --recursive).
var lsLongOptions = map[string]bool{
	"--": true, "--all": true, "--almost-all": true, "--directory": true,
	"--human-readable": true, "--classify": true, "--color": true,
	"--group-directories-first": true, "--inode": true, "--size": true,
}

// lsArgsOK refuses ls -R and every long option not in lsLongOptions.
func lsArgsOK(args []string) bool {
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--color="):
		case strings.HasPrefix(a, "--"):
			if !lsLongOptions[a] {
				return false
			}
		case strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'R'):
			return false
		}
	}
	return true
}

// duLongOptions are the du long options metadataGlobText accepts; any
// other one is refused (--files0-from and -X read a file, and GNU du
// accepts a prefix of a long option).
var duLongOptions = map[string]bool{
	"--": true, "--summarize": true, "--human-readable": true, "--total": true,
	"--apparent-size": true, "--one-file-system": true, "--bytes": true, "--si": true,
}

// duArgsOK accepts du short options of "shckmbxLPH0" and -d N, and the
// long options of duLongOptions and --max-depth=N. -a, which lists every
// file below the operands, is refused.
func duArgsOK(args []string) bool {
	for i, a := range args {
		switch {
		case strings.HasPrefix(a, "--max-depth="):
		case strings.HasPrefix(a, "--"):
			if !duLongOptions[a] {
				return false
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for k, c := range a[1:] {
				if c == 'd' {
					v := a[k+2:]
					if v == "" && i+1 < len(args) {
						v = args[i+1]
					}
					if !numberWordRe.MatchString(v) {
						return false
					}
					break
				}
				if !strings.ContainsRune("shckmbxLPH0", c) {
					return false
				}
			}
		}
	}
	return true
}

// statArgsOK accepts stat short options of "Lftc" (-c takes a format) and
// the long options --format=, --printf=, --terse, --dereference and
// --file-system.
func statArgsOK(args []string) bool {
	values := optionValues("stat", args)
	for i, a := range args {
		if values[i] {
			continue
		}
		switch {
		case a == "--", a == "--terse", a == "--dereference", a == "--file-system",
			strings.HasPrefix(a, "--format="), strings.HasPrefix(a, "--printf="):
		case strings.HasPrefix(a, "--"):
			return false
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for _, c := range a[1:] {
				if !strings.ContainsRune("Lftc", c) {
					return false
				}
			}
		}
	}
	return true
}
