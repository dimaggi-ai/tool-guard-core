package engine

import (
	"path"
	"path/filepath"
	"strings"
)

// split and csplit write the pieces of a file under names made of a prefix
// and a suffix: split IN PREFIX writes PREFIXaa, PREFIXab… (suffixes of
// letters or digits, of any length with -a N), and csplit -f PREFIX IN
// PATTERN writes PREFIX00, PREFIX01… (any text with -b FORMAT). A prefix
// that is not a protected path still names one when a protected path in
// its directory starts with it: split IN ~/.bash can write ~/.bashrc.
// The split --filter text gets each name in $FILE.

// splitProgs are the programs that write pieces under a prefix, with their
// default prefix.
var splitProgs = map[string]string{"split": "x", "gsplit": "x", "csplit": "xx", "gcsplit": "xx"}

// splitLongOpts are the long options of split and csplit: true when the
// option takes a value. --numeric-suffixes and --hex-suffixes take one only
// glued with "=".
var splitLongOpts = map[string]map[string]bool{
	"split": {
		"suffix-length": true, "additional-suffix": true, "bytes": true, "line-bytes": true,
		"lines": true, "number": true, "separator": true, "filter": true,
		"numeric-suffixes": false, "hex-suffixes": false, "elide-empty-files": false,
		"unbuffered": false, "verbose": false, "help": false, "version": false,
	},
	"csplit": {
		"suffix-format": true, "prefix": true, "digits": true,
		"keep-files": false, "suppress-matched": false, "quiet": false, "silent": false,
		"elide-empty-files": false, "help": false, "version": false,
	},
}

// splitShortOpts are the short options of split and csplit: the letters
// that take a value, then the ones that do not. split reads a digit as a
// part of a line count (split -100 IN); BSD split -p takes a pattern.
// csplit -q is -s.
var splitShortOpts = map[string][2]string{
	"split":  {"abClnpt", "dxeu0123456789"},
	"csplit": {"bfn", "kqsz"},
}

// splitCall is what a split or csplit call writes.
type splitCall struct {
	// prefix is the prefix word; for split with no PREFIX operand and
	// csplit with no -f it is the default prefix.
	prefix shellToken
	// tail is a pattern of what follows the prefix in each name: "*", and
	// for split the --additional-suffix after it.
	tail string
	// unknown is a word the check cannot read that is part of the names:
	// a suffix or format with an expansion or a "/".
	unknown shellToken
	// sure is false when the grammar did not know an option; then any
	// operand may be the prefix.
	sure bool
	// ops are the operands.
	ops []shellToken
	// stdout is true when split -n K/N (or l/K/N, r/K/N) writes chunk K
	// to standard output and no piece.
	stdout bool
	// spread are the words with an expansion outside quotes, which a
	// shell can split into more words: any of them may be the prefix.
	spread []shellToken
}

// splitFieldSplits reports whether the shell can split the word into more
// words: it holds an expansion outside quotes.
func splitFieldSplits(w shellToken) bool {
	if !w.unresolved {
		return false
	}
	double := false
	for i := 0; i < len(w.raw); i++ {
		if !double {
			if next, ok := skipShellQuote(w.raw, i); ok {
				i = next - 1
				continue
			}
		}
		switch c := w.raw[i]; {
		case c == '\\':
			i++
		case c == '"':
			double = !double
		case (c == '$' || c == '`') && !double:
			return true
		}
	}
	return false
}

// readSplitCall reads the arguments of a split or csplit call. GNU getopt
// takes the options before and after the operands, and a long option
// abbreviated to a part no other option starts with.
func readSplitCall(prog string, args []shellToken) splitCall {
	kind := strings.TrimPrefix(prog, "g")
	c := splitCall{prefix: plainWord(splitProgs[prog]), tail: "*", sure: true}
	suffix := ""
	set := func(name string, v shellToken) {
		switch {
		case kind == "split" && name == "additional-suffix",
			kind == "csplit" && name == "suffix-format":
			switch {
			case v.unresolved || strings.Contains(v.value, "/"):
				c.unknown = v
			case kind != "split":
			case strings.ContainsAny(v.value, `*?[\`):
				// A character a pattern reads: any text.
				suffix = "*"
			default:
				suffix = v.value
			}
		case kind == "csplit" && name == "prefix":
			c.prefix = v
		case kind == "split" && name == "number":
			c.stdout = !v.unresolved && splitChunkToStdout.MatchString(v.value)
		}
	}
	shortName := map[byte]string{'a': "suffix-length", 'b': "suffix-format", 'f': "prefix"}
	if kind == "split" {
		shortName['b'] = "bytes"
		shortName['n'] = "number"
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		v := a.value
		next := func() shellToken {
			if i+1 < len(args) {
				i++
				if splitFieldSplits(args[i]) {
					c.sure = false
					c.spread = append(c.spread, args[i])
				}
				return args[i]
			}
			return shellToken{}
		}
		// An expansion outside quotes can make more words than one, and
		// any of them may be an operand: the prefix is not known.
		if splitFieldSplits(a) {
			c.sure = false
			c.spread = append(c.spread, a)
		}
		if a.unresolved {
			// The marks show where the expansions are: in an option
			// name the option is not known, in a value the value is
			// not, and at the start the word may be an option or an
			// operand.
			v = wordMarked(a)
			if v == "" || v[0] == byte(shellUnresolvedMark) {
				c.sure = false
				c.ops = append(c.ops, a)
				continue
			}
		}
		switch {
		case v == "--":
			for _, w := range args[i+1:] {
				if splitFieldSplits(w) {
					c.sure = false
					c.spread = append(c.spread, w)
				}
			}
			c.ops = append(c.ops, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(v, "--"):
			name, val, glued := strings.Cut(v[2:], "=")
			full, takes, ok := splitLongOpt(kind, name)
			switch {
			case !ok:
				c.sure = false
			case glued:
				set(full, shellToken{kind: tokWord, value: val, raw: a.raw, marked: val, unresolved: a.unresolved})
			case takes:
				set(full, next())
			}
		case strings.HasPrefix(v, "-") && v != "-":
			opts := splitShortOpts[kind]
		cluster:
			for k := 1; k < len(v); k++ {
				switch {
				case strings.IndexByte(opts[0], v[k]) >= 0:
					name := shortName[v[k]]
					if k+1 < len(v) {
						val := v[k+1:]
						set(name, shellToken{kind: tokWord, value: val, raw: a.raw, marked: val, unresolved: a.unresolved})
					} else {
						set(name, next())
					}
					break cluster
				case strings.IndexByte(opts[1], v[k]) >= 0:
				default:
					c.sure = false
					break cluster
				}
			}
		default:
			c.ops = append(c.ops, a)
		}
	}
	if kind == "split" {
		if len(c.ops) > 1 {
			c.prefix = c.ops[1]
		}
		c.tail += suffix
	}
	return c
}

// splitLongOpt returns the long option of prog that name is or is the
// start of, and whether it takes a value.
func splitLongOpt(kind, name string) (string, bool, bool) {
	opts := splitLongOpts[kind]
	if takes, ok := opts[name]; ok {
		return name, takes, true
	}
	found := ""
	for o := range opts {
		if name != "" && strings.HasPrefix(o, name) {
			if found != "" {
				return "", false, false
			}
			found = o
		}
	}
	if found == "" {
		return "", false, false
	}
	return found, opts[found], true
}

// splitPrefixOf returns the prefix a split call gives its --filter text in
// $FILE, when the check reads the call with certainty.
func splitPrefixOf(prog string, args []shellToken) (shellToken, bool) {
	c := readSplitCall(prog, args)
	if !c.sure || c.prefix.unresolved || c.unknown.raw != "" || c.unknown.unresolved {
		return shellToken{}, false
	}
	return c.prefix, true
}

// splitOutputTouchesProtected reports a split or csplit call whose pieces
// can be a protected path: a prefix in a protected directory, a protected
// path in the prefix's directory whose name starts with the prefix's last
// part, or such a name that is a symbolic link now (assignFreshReaches). A
// prefix or suffix the check cannot read is a hit. args are the words after
// the program as written; a relative prefix is read under base.
func splitOutputTouchesProtected(prog string, args []shellToken, base string, prefixes []string) (bool, string) {
	if _, ok := splitProgs[prog]; !ok {
		return false, ""
	}
	c := readSplitCall(prog, args)
	if c.stdout && c.sure {
		return false, ""
	}
	if c.unknown.raw != "" || c.unknown.unresolved {
		return true, "a " + prog + " suffix the check cannot read, " + shortRaw(c.unknown.raw)
	}
	cands := []shellToken{c.prefix}
	if !c.sure {
		// Any operand may be the prefix.
		cands = append(cands, c.ops...)
		cands = append(cands, c.spread...)
	}
	for _, p := range cands {
		if p.unresolved {
			return true, "a " + prog + " prefix the check cannot read, " + shortRaw(p.raw)
		}
		if p.value == "" {
			// An empty prefix: the pieces are named by the suffix
			// alone, in the working directory.
			p = plainWord("./")
		}
		v := expandUserPath(rebaseWord(p, base).value)
		dir, name := path.Split(filepath.ToSlash(v))
		pat := c.tail
		if name != "" {
			if strings.ContainsAny(name, `*?[\`) {
				name = "*"
			}
			pat = name + c.tail
		}
		if dir == "" {
			dir = "."
		}
		if assignFreshReaches([]assignFresh{{dir: dir, pattern: pat}}, prefixes) {
			return true, "a " + prog + " piece whose name starts with " + shortRaw(p.raw)
		}
	}
	return false, ""
}

// splitChunkToStdout is a split -n value that sends one chunk to standard
// output: K/N, l/K/N or r/K/N.
var splitChunkToStdout = lazyRegexp(`^(?:[lr]/)?[0-9]+/[0-9]+$`)

// splitFileVar matches $FILE and ${FILE} in a split --filter text.
var splitFileVar = lazyRegexp(`\$\{FILE\}|\$FILE\b`)

// splitFileName matches any other use of the name FILE: an assignment
// (FILE=x, read FILE, for FILE in) or an expansion with an operator
// (${FILE%.gz}). It is matched after splitNameQuotes removed what a shell
// removes from a word or can expand to nothing in it: read F\ILE, read
// FI""LE, read F$'I'LE and read F{I,}LE all set FILE.
var splitFileName = lazyRegexp(`\bFILE\b`)

var splitNameQuotes = strings.NewReplacer(`\`, "", `'`, "", `"`, "", "$", "", "{", "", "}", "", ",", "", "[", "", "]", "")

// splitPlainName matches a prefix that a shell reads as one word with no
// expansion, quoted or not. A ~ counts only inside a name (C:/Users/RUNNER~1
// on Windows): splitTildeHome matches one that a shell can read as a home
// directory, at the start or after = or :.
var splitPlainName = lazyRegexp(`^[A-Za-z0-9._/+@%:,=~-]+$`)

var splitTildeHome = lazyRegexp(`(?:^|[=:])~`)

// splitPlain reports whether a shell reads the prefix v as one word with no
// expansion.
func splitPlain(v string) bool {
	return splitPlainName.MatchString(v) && !splitTildeHome.MatchString(v)
}

// splitFilterRuns puts the name of the first piece in place of $FILE in the
// runs of a split --filter text: split sets FILE to each name it would
// write, the prefix with a suffix. Every such name starts with the prefix,
// which splitOutputTouchesProtected checks with any suffix, so the first
// name stands for all of them. A prefix the check cannot read with
// certainty, or one a shell would split or expand, leaves $FILE as it is: an
// expansion whose value is not known. So does a filter that uses the name
// FILE in another way.
func splitFilterRuns(prog string, runs []shellRun, words []shellToken) []shellRun {
	p, ok := splitPrefixOf(prog, words[1:])
	if !ok {
		return runs
	}
	v := filepath.ToSlash(expandUserPath(p.value))
	if !splitPlain(v) {
		return runs
	}
	name := v + "aa"
	for k := range runs {
		// A filter that sets FILE itself writes to the name it set,
		// which this check does not follow: $FILE stays unknown.
		if splitFileName.MatchString(splitNameQuotes.Replace(splitFileVar.ReplaceAllLiteralString(runs[k].text, ""))) {
			continue
		}
		runs[k].text = splitFileVar.ReplaceAllLiteralString(runs[k].text, name)
		runs[k].marked = splitFileVar.ReplaceAllLiteralString(runs[k].marked, name)
	}
	return runs
}
