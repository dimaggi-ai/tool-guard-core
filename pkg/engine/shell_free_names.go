package engine

import (
	"os"
	"path"
	"regexp"
	"strings"
)

// freeNameReadings reads a command that uses names it never assigns:
//
//	cp a.txt "$OUT/dir/x.txt"
//	rm -rf "$D/x"
//
// Without it each such word is unresolved and the protected-path check
// denies it, although nothing in the command can make it reach a protected
// path. The value of a free name comes from the environment the shell starts
// with, which the command does not show.
//
// It returns the texts the protected-path check reads in place of cmd. In
// each text every use of a free name holds one value:
//
//   - nothing, so "$D/x" reads as "/x";
//   - ".", so "$D/x" reads as "./x", a path under the working directory;
//   - the value the name has in the environment of this process, when it
//     has one (tg hook runs with the environment of the agent that starts
//     it), and nothing otherwise.
//
// A caller checks every text and takes the strictest answer, so a free name
// that holds a protected path in this environment still denies.
//
// ok is false, and the command must be checked as written, unless every one
// of these holds. They are deliberately narrow: a word the function is not
// sure about stays unresolved, which the callers treat as before.
//
//   - The text has no backslash, backquote, "$(", "<<", "<(", ">(" or "#",
//     and no command that runs a string or a file in the current shell
//     (assignRunsText) or that gives a value to a name the text does not
//     spell out (freeNameSetsText: read, declare, export, printf -v, ...).
//   - At least one name is free: it appears only as $NAME or ${NAME},
//     outside single quotes, not followed by "[" or ":", and is not a name a
//     shell gives a meaning to (assignSpecialName). A name that appears in
//     any other form anywhere in the text (NAME=x, for NAME in, ${NAME:-x},
//     a plain word) is not free; a leading literal assignment of it is read
//     by leadingAssignReadings instead.
//   - No use of a free name is followed by a path whose first parts are the
//     last parts of a protected path ("$X/.claude/settings.json" with
//     ~/.claude protected): such a word can reach the protected path for
//     some value of the name, so it stays unresolved and fails closed.
//   - The environment value of each free name, when set, holds only letters,
//     digits and _ . / + : @ % , ~ -.
func freeNameReadings(cmd string, prefixes []string) (texts []string, ok bool) {
	return freeNameReadingsEnv(cmd, prefixes, os.LookupEnv)
}

func freeNameReadingsEnv(cmd string, prefixes []string, lookup func(string) (string, bool)) (texts []string, ok bool) {
	if strings.ContainsAny(cmd, "\\`#") {
		return nil, false
	}
	for _, bad := range []string{"$(", "<<", "<(", ">("} {
		if strings.Contains(cmd, bad) {
			return nil, false
		}
	}
	if assignRunsText.MatchString(cmd) || freeNameSetsText.MatchString(cmd) {
		return nil, false
	}
	if freeNamePrintV.MatchString(cmd) {
		return nil, false
	}

	type use struct {
		start, end int
		name       string
		quoted     bool
	}
	var uses []use
	dropped := map[string]bool{}
	single, double := false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\'' && !double:
			single = !single
			continue
		case c == '"' && !single:
			double = !double
			continue
		}
		if !isNameStart(c) || (i > 0 && isNameChar(cmd[i-1])) {
			continue
		}
		j := i
		for j < len(cmd) && isNameChar(cmd[j]) {
			j++
		}
		name := cmd[i:j]
		start, end, isUse := i, j, false
		switch {
		case i >= 1 && cmd[i-1] == '$' && (i < 2 || cmd[i-2] != '$'):
			start, isUse = i-1, true
			if j < len(cmd) && (cmd[j] == '[' || cmd[j] == ':') {
				isUse = false
			}
		case i >= 2 && cmd[i-2:i] == "${" && (i < 3 || cmd[i-3] != '$') && j < len(cmd) && cmd[j] == '}':
			start, end, isUse = i-2, j+1, true
		}
		if !isUse || single {
			dropped[name] = true
		} else {
			uses = append(uses, use{start, end, name, double})
		}
		i = j - 1
	}
	if single || double {
		return nil, false
	}
	// A name used as a program, or as the applet of a multi-call program
	// (busybox $L), chooses what runs and is not a path: it stays unresolved.
	for _, seg := range splitShellSegments(tokenizeShellZsh(cmd)) {
		words := stripCommandPrefix(commandWords(seg))
		if len(words) == 0 {
			continue
		}
		progWords := words[:1]
		if len(words) > 1 && !words[0].unresolved && multiCallPrograms[path.Base(words[0].value)] {
			progWords = words[:2]
		}
		for _, w := range progWords {
			for _, m := range freeNameUseRe.FindAllStringSubmatch(w.raw, -1) {
				dropped[m[1]+m[2]] = true
			}
		}
	}
	// HOME is the one name a shell gives a meaning to that is read: its
	// value is the home directory of this process, as for ~.
	home, homeErr := shellHomeDir()
	free := map[string]bool{}
	for _, u := range uses {
		if dropped[u.name] || (assignSpecialName(u.name) && !(u.name == "HOME" && homeErr == nil && home != "")) {
			continue
		}
		free[u.name] = true
	}
	// Every use of a free name must start a word and be the directory part
	// of a path ($D/x, "$D/x", "$D"/x). A use with no "/" after it can be a
	// whole command text (bash -c "$CMD"), an option or a file name, and a
	// use inside a word can be part of a program text (sed "s/$OLD/$NEW/",
	// where a value can add the w flag and a file name) or of an option
	// value: no value read here stands for those.
	for _, u := range uses {
		if free[u.name] && (!freeUseStartsWord(cmd, u.start) || !freeUseIsDirectory(cmd[u.end:])) {
			delete(free, u.name)
		}
	}
	if len(free) == 0 {
		return nil, false
	}
	envValues := map[string]string{}
	for name := range free {
		v, set := lookup(name)
		if name == "HOME" {
			v, set = home, true
		}
		if !set {
			continue
		}
		if !freeNameSafeValue.MatchString(v) {
			return nil, false
		}
		envValues[name] = v
	}
	for _, u := range uses {
		if free[u.name] && u.name != "HOME" && freeUseReachesProtected(cmd[u.end:], prefixes) {
			return nil, false
		}
	}

	seen := map[string]bool{}
	for _, value := range []func(string) string{
		func(string) string { return "" },
		func(string) string { return "." },
		func(name string) string { return envValues[name] },
	} {
		var b strings.Builder
		last := 0
		for _, u := range uses {
			if !free[u.name] {
				continue
			}
			b.WriteString(cmd[last:u.start])
			v := value(u.name)
			if u.name == "HOME" {
				v = home // HOME has one value
			}
			if v == "" && !u.quoted {
				// An empty quoted word keeps the place of the use, so
				// `> $D/x` keeps a word before the slash.
				v = `""`
			}
			b.WriteString(v)
			last = u.end
		}
		b.WriteString(cmd[last:])
		if text := b.String(); !seen[text] {
			seen[text] = true
			texts = append(texts, text)
		}
	}
	return texts, true
}

// freeNameUseRe matches a use of a name: $NAME or ${NAME}.
var freeNameUseRe = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)

// freeUseStartsWord reports whether the use at start begins a shell word,
// after at most one opening double quote.
func freeUseStartsWord(cmd string, start int) bool {
	i := start - 1
	if i >= 0 && cmd[i] == '"' {
		i--
	}
	return i < 0 || strings.IndexByte(" \t\n;&|()<>", cmd[i]) >= 0
}

// freeUseIsDirectory reports whether the text after a use starts, after any
// closing quotes, with "/".
func freeUseIsDirectory(after string) bool {
	after = strings.TrimLeft(after, "\"'")
	return strings.HasPrefix(after, "/")
}

// freeNameSetsText matches a command that can give a value to a name that
// is not written in the text (read "$N", declare "$N=v", printf -v "$N").
var freeNameSetsText = regexp.MustCompile(`(^|[\s;&|(){}!])(read|mapfile|readarray|getopts|declare|typeset|local|export|readonly|let|vared|zparseopts|integer|float|set|unset)(\s|$)`)

// freeNamePrintV matches printf -v and print -v, which assign the output to
// a name given as an argument.
var freeNamePrintV = regexp.MustCompile(`(^|[\s;&|(){}!])print(f)?\s[^;&|\n]*-v`)

// freeNameSafeValue matches an environment value that can stand in the
// command text without quoting.
var freeNameSafeValue = regexp.MustCompile(`^[A-Za-z0-9_./+:@%,~-]*$`)

// freeUseReachesProtected reports whether the text after a use of a free
// name ("/.claude/x" in "$X/.claude/x") starts with the last parts of a
// protected path. For some value of the name the word is then that path or
// a path inside it. The parts are compared as file name patterns, so a glob
// in the text counts.
func freeUseReachesProtected(after string, prefixes []string) bool {
	// The rest of the shell word, without its quotes: "$X"'/.claude' is one
	// word. A blank inside quotes ends the reading too, which can only
	// shorten the path compared.
	var word strings.Builder
	for i := 0; i < len(after); i++ {
		c := after[i]
		if c == '"' || c == '\'' {
			continue
		}
		if strings.IndexByte(" \t\n;&|()<>", c) >= 0 {
			break
		}
		word.WriteByte(c)
	}
	after = word.String()
	if !strings.HasPrefix(after, "/") {
		return false
	}
	parts := strings.FieldsFunc(after, func(r rune) bool { return r == '/' })
	if len(parts) == 0 {
		return false
	}
	// A tail that walks up cannot be placed: for some value of the free name it
	// lands on a protected path. Reading it as safe let
	//   cp evil.json "$D/../.claude/settings.json"
	// through the floor. It stays under review, and the floor denies it.
	for _, p := range parts {
		if p == ".." {
			return true
		}
	}
	for _, prefix := range prefixes {
		pp := strings.FieldsFunc(normalizeIfWindowsPath(prefix), func(r rune) bool { return r == '/' })
		fold := ignoresCase(prefix)
		// The protected path ends with some run of the parts written in the
		// text: "$X/.claude/settings.json" reaches any protected path whose last
		// two parts are .claude and settings.json, whatever the name holds. Any
		// run is checked, not only the leading one, so a prefix of unrelated
		// parts ("$X/tmp/x/.claude/settings.json") cannot hide the reach.
		for i := range parts {
			for k := 1; k <= len(parts)-i && k <= len(pp); k++ {
				if freePartsMatch(parts[i:i+k], pp[len(pp)-k:], fold) {
					return true
				}
			}
		}
	}
	return false
}

func freePartsMatch(pats, names []string, fold bool) bool {
	for i := range pats {
		pat, name := pats[i], names[i]
		if fold {
			pat, name = strings.ToLower(pat), strings.ToLower(name)
		}
		if pat == name {
			continue
		}
		if m, err := path.Match(pat, name); err == nil && m {
			continue
		}
		return false
	}
	return true
}
