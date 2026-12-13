package engine

import (
	"path/filepath"
	"strings"
)

// interpSpec describes how a script interpreter takes program code.
type interpSpec struct {
	// code are the short option letters whose value is program code
	// (python -c, node -e/-p, perl -e/-E, php -r).
	code string
	// arg are the short option letters that take a value: the rest of the
	// cluster, or the next word when the letter ends it (python -W ignore,
	// ruby -rfileutils). With attached set the value is the next word only
	// for the letters in nextArg (perl -I dir).
	arg      string
	attached bool
	nextArg  string
	// stop are option letters after which the next words are a script or
	// module and its arguments (python -m mod, php -f file).
	stop string
	// file are option letters whose value is a program file (awk -f): the
	// operands are then not program code.
	file string
	// longCode, longArg and longFile are long options whose value is code,
	// long options that take a value, and long options whose value is a
	// program file.
	longCode, longArg, longFile map[string]bool
	// firstOperandIsCode: the first operand is the program (awk 'prog').
	firstOperandIsCode bool
}

// inlineInterpreters are the interpreters whose program code the floor
// reads for a path built from the home directory.
var inlineInterpreters = map[string]interpSpec{
	"python": {code: "c", arg: "WXQ", stop: "m", longArg: map[string]bool{"check-hash-based-pycs": true}},
	"node": {code: "ep", arg: "rC", longCode: map[string]bool{"eval": true, "print": true},
		longArg: map[string]bool{"require": true, "import": true, "loader": true, "experimental-loader": true,
			"conditions": true, "env-file": true, "input-type": true, "title": true, "dns-result-order": true,
			"max-old-space-size": true, "stack-size": true, "inspect-port": true, "debug-port": true,
			"unhandled-rejections": true, "experimental-default-type": true, "disable-warning": true,
			"redirect-warnings": true, "openssl-config": true, "icu-data-dir": true, "diagnostic-dir": true}},
	"bun": {code: "ep", arg: "r", longCode: map[string]bool{"eval": true, "print": true},
		longArg: map[string]bool{"preload": true, "require": true, "env-file": true, "cwd": true, "config": true}},
	"ruby": {code: "e", arg: "CEFIr"},
	// perl -l and -0 take only attached digits, so they are not listed:
	// in -le the e is the code option.
	"perl": {code: "eE", arg: "MmIxFiCdD", attached: true, nextArg: "I"},
	"php":  {code: "rBRE", arg: "cdz", stop: "f"},
	"lua":  {code: "e", arg: "l"},
	"deno": {},
	"awk": {code: "e", arg: "vF", file: "fE", firstOperandIsCode: true,
		longCode: map[string]bool{"source": true},
		longArg:  map[string]bool{"assign": true, "field-separator": true, "include": true, "load": true},
		longFile: map[string]bool{"file": true, "exec": true}},
}

// codeLaunchers are commands that run another command given in their
// words (env, sudo, timeout, find -exec, xargs, uv run, npx).
var codeLaunchers = map[string]bool{
	"find": true, "fd": true, "uv": true, "uvx": true, "poetry": true, "pipenv": true,
	"pdm": true, "hatch": true, "rye": true, "conda": true, "mamba": true, "micromamba": true,
	"pixi": true, "npx": true, "bunx": true, "pnpm": true, "yarn": true, "nix-shell": true,
	"direnv": true, "flock": true, "strace": true, "ltrace": true, "valgrind": true,
	"firejail": true, "bwrap": true, "systemd-run": true, "watch": true, "parallel": true,
	"caffeinate": true, "unbuffer": true, "torsocks": true,
}

// noStdinLaunchers run the command with an input of their own, so the
// interpreter does not read the standard input of the command line.
var noStdinLaunchers = map[string]bool{"find": true, "fd": true, "xargs": true, "parallel": true, "watch": true}

// homeSourceRe matches a name for the home directory in program code: the
// HOME variable read from the environment (os.environ["HOME"],
// process.env.HOME, $ENV{HOME}, ENVIRON["HOME"], "$HOME"), USERPROFILE,
// the home functions of the common script languages, the password
// database, and a quoted ~. A bare word HOME is not one.
var homeSourceRe = lazyRegexp(`(?i:\benviron\b|\bgetenv\b|\benv\b|_SERVER)[^;\n]{0,16}?\bHOME\b|\$\{?HOME\b|\bUSERPROFILE\b|(?i:expanduser|expand_path|homedir|userhomedir|pw_dir|getpw|dir\.home|path\.home)|\.home\(\)|["'\x60]~["'/\x60]`)

// pathJoinRe matches code that joins path parts: os.path.join, path.join,
// File.join, filepath.Join, a bare join(, path.resolve, expand_path, and
// the pathlib / operator (Path.home() / ".claude/settings.json").
var pathJoinRe = lazyRegexp(`(?i)(?:^|[^\w.])join\(|(?:path|file|filepath|posixpath|ntpath|paths)\.join\(|\bresolve\(|expand_path\(|[\w)]\s*/\s*["'\x60]`)

// codeLiteralRe matches one quoted string literal on one line. A backslash
// escapes the next character, so "\"" is one literal.
var codeLiteralRe = lazyRegexp("\"((?:\\\\.|[^\"\\\\\\n])*)\"|'((?:\\\\.|[^'\\\\\\n])*)'|\x60((?:\\\\.|[^\x60\\\\\\n])*)\x60")

// varSlashRe matches the part of a literal after an interpolated variable
// ("$h/.claude/settings.json", "${h}/...").
var varSlashRe = lazyRegexp(`\$\{?[A-Za-z_]\w*\}?(/[^$]*)$`)

// inlineInterpreter returns the interpreter a program name stands for
// (python3.12 is python, nodejs is node, gawk is awk), or "".
func inlineInterpreter(name string) string {
	b := strings.ToLower(filepath.Base(name))
	b = strings.TrimSuffix(b, ".exe")
	switch b {
	case "nodejs", "ts-node", "ts-node-esm", "tsx":
		// ts-node and tsx run node with a TypeScript loader: -e, -p and
		// --eval take JavaScript as node's do.
		return "node"
	case "luajit":
		return "lua"
	case "gawk", "mawk", "nawk", "busybox-awk":
		return "awk"
	case "pypy", "pypy3":
		return "python"
	}
	t := strings.TrimRight(b, "0123456789.")
	if _, ok := inlineInterpreters[t]; ok {
		return t
	}
	return ""
}

// tokenCode is the text of a word as program code: its value, and for a
// word with an expansion also its source text ("open('$HOME'+...)").
func tokenCode(w shellToken) string {
	if w.unresolved {
		return w.value + "\n" + w.raw
	}
	return w.value
}

// inlineCodeTexts returns the program code a command hands to a script
// interpreter: the interpreter is the command (python3 -c CODE) or a word
// after a launcher (find -exec node -e CODE, env H=x python3 -c CODE, uv
// run python -c CODE). All the code of one interpreter call is one text,
// with the words before the interpreter (H="$HOME") and the words after the
// code, which the code reads as its arguments. When an interpreter reads its
// program from standard input (python3 -, node with no script) and the
// command has a pipe or an input redirection, the here-documents and the
// words of the command are one more text.
func inlineCodeTexts(cmd string, toks []shellToken) []string {
	var texts []string
	stdin := false
	for _, seg := range splitShellSegments(toks) {
		words := append([]shellToken(nil), commandWords(seg)...)
		for j := range words {
			if words[j].unresolved {
				if v, ok := ansiCWordValue(words[j].raw); ok {
					words[j].value, words[j].unresolved = v, false
				}
			}
		}
		start := 0
		for start < len(words) && isAssignmentWord(words[start]) {
			start++
		}
		if start >= len(words) || words[start].unresolved {
			continue
		}
		head := strings.ToLower(filepath.Base(words[start].value))
		launcher := codeLaunchers[head] || shellWrapperProgs[head]
		for j := start; j < len(words); j++ {
			w := words[j]
			if w.unresolved || isAssignmentWord(w) {
				continue
			}
			prog := inlineInterpreter(w.value)
			if prog == "" {
				continue
			}
			code, reads := interpreterCode(prog, words[j+1:])
			if len(code) > 0 {
				text := strings.Join(code, "\n")
				for _, p := range words[:j] {
					text += "\n" + p.raw
				}
				texts = append(texts, text)
			}
			if reads && (j == start || !noStdinLaunchers[head]) {
				stdin = true
			}
			if j == start || !launcher {
				// The words after the interpreter are its own.
				break
			}
		}
	}
	if !stdin || !strings.ContainsAny(cmd, "|<") {
		return texts
	}
	var b strings.Builder
	if strings.Contains(cmd, "<<") {
		if _, docs, ok := splitHereDocs(cmd); ok {
			for _, d := range docs {
				b.WriteString(d.text() + "\n")
			}
		} else {
			b.WriteString(cmd + "\n")
		}
	}
	for _, t := range toks {
		if t.kind != tokWord {
			continue
		}
		if t.unresolved {
			if v, ok := ansiCWordValue(t.raw); ok {
				b.WriteString(v + "\n")
				continue
			}
		}
		b.WriteString(tokenCode(t) + "\n")
	}
	return append(texts, b.String())
}

// ansiCWordValue returns the value of a shell word made only of
// single-quoted parts, ANSI-C $'...' parts, double-quoted parts without
// an expansion, and plain characters ($'\x48OME', 'HO'$'\x4d”E',
// ""$'...'), which the tokenizer leaves unresolved. It returns false for
// any other word.
func ansiCWordValue(raw string) (string, bool) {
	if !strings.Contains(raw, "$'") {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(raw); {
		switch c := raw[i]; {
		case c == '\'':
			j := strings.IndexByte(raw[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			b.WriteString(raw[i+1 : i+1+j])
			i += j + 2
		case c == '"':
			j := strings.IndexByte(raw[i+1:], '"')
			if j < 0 {
				return "", false
			}
			part := raw[i+1 : i+1+j]
			if strings.ContainsAny(part, "$`\\") {
				return "", false
			}
			b.WriteString(part)
			i += j + 2
		case c == '$' && i+1 < len(raw) && raw[i+1] == '\'':
			// bash finds the closing quote first, a backslash always
			// pairing with the next byte ($'\c\'' does not end at \'),
			// and only then decodes the escapes between.
			end := i + 2
			for end < len(raw) && raw[end] != '\'' {
				if raw[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(raw) {
				return "", false
			}
			body := raw[i+2 : end]
			for k := 0; k < len(body); {
				if body[k] != '\\' {
					b.WriteByte(body[k])
					k++
					continue
				}
				n, used := ansiCEscape(body[k+1:])
				if used == 0 {
					return "", false
				}
				b.WriteString(n)
				k += 1 + used
			}
			i = end + 1
		case c == '\\':
			if i+1 >= len(raw) {
				return "", false
			}
			b.WriteByte(raw[i+1])
			i += 2
		case c == '$' || c == '`':
			return "", false
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), true
}

// ansiCEscape decodes the escape after a backslash in $'...' and returns
// its text and the number of bytes it used, or 0 at the end of the text.
// An escape bash does not know stays a backslash and the letter.
func ansiCEscape(s string) (string, int) {
	if s == "" {
		return "", 0
	}
	hexVal := func(s string, max int) (rune, int) {
		var v rune
		n := 0
		for n < len(s) && n < max {
			c := s[n]
			switch {
			case c >= '0' && c <= '9':
				v = v*16 + rune(c-'0')
			case c >= 'a' && c <= 'f':
				v = v*16 + rune(c-'a'+10)
			case c >= 'A' && c <= 'F':
				v = v*16 + rune(c-'A'+10)
			default:
				return v, n
			}
			n++
		}
		return v, n
	}
	switch c := s[0]; c {
	case 'n':
		return "\n", 1
	case 't':
		return "\t", 1
	case 'r':
		return "\r", 1
	case 'a', 'b', 'e', 'E', 'f', 'v':
		return " ", 1
	case '\\', '\'', '"', '?':
		return string(c), 1
	case 'c':
		// \cX is the control character of X (\cJ is a newline, \c? is
		// DEL); bash reads \c\\ as one control-backslash.
		switch {
		case len(s) < 2:
			return "\\c", 1
		case s[1] == '?':
			return "\x7f", 2
		case strings.HasPrefix(s[1:], `\\`):
			return "\x1c", 3
		}
		return string(s[1] & 0x1f), 2
	case 'x':
		v, n := hexVal(s[1:], 2)
		if n == 0 {
			return "\\x", 1
		}
		return string(byte(v)), 1 + n
	case 'u', 'U':
		max := 4
		if c == 'U' {
			max = 8
		}
		v, n := hexVal(s[1:], max)
		if n == 0 {
			return "\\" + string(c), 1
		}
		return string(v), 1 + n
	case '0', '1', '2', '3', '4', '5', '6', '7':
		v, n := 0, 0
		for n < len(s) && n < 3 && s[n] >= '0' && s[n] <= '7' {
			v = v*8 + int(s[n]-'0')
			n++
		}
		return string(byte(v)), n
	}
	return "\\" + s[:1], 1
}

// infoOptions print information and exit; with one the interpreter does
// not read a program from standard input.
var infoOptions = map[string]bool{"--version": true, "-V": true, "--help": true, "-h": true, "-?": true, "-v": true}

// interpreterCode reads the words after an interpreter. It returns the
// program code they hold, each with the words after it appended as quoted
// strings, and whether the interpreter reads its program from standard
// input (no code option and no script, or the script "-"). The source text
// of an option value (awk -v h="$HOME") and of an argument the shell
// expands ("$HOME") is appended too, so that a home directory handed to the
// code that way is seen.
func interpreterCode(prog string, args []shellToken) (texts []string, stdin bool) {
	codes, optRaw, stdin := interpreterCodeWords(prog, args)
	for _, c := range codes {
		w := args[c.i]
		code := tokenCode(w)
		if c.off > 0 {
			code = w.value[min(c.off, len(w.value)):]
			if c.long || w.unresolved {
				code += "\n" + w.raw
			}
		}
		var b strings.Builder
		b.WriteString(code)
		for _, a := range args[c.rest:] {
			if a.unresolved {
				b.WriteString("\n" + a.raw)
				continue
			}
			for _, line := range strings.Split(a.value, "\n") {
				if strings.Contains(line, "\"") {
					b.WriteString("\n" + line)
				} else {
					b.WriteString("\n\"" + line + "\"")
				}
			}
		}
		if len(optRaw) > 0 {
			b.WriteString("\n" + strings.Join(optRaw, "\n"))
		}
		texts = append(texts, b.String())
	}
	return texts, stdin
}

// interpCodeWord is one program code an interpreter call runs: the value
// of args[i] from byte off on. long: the code is glued to a long option
// (--eval=CODE). rest is the index of the first word the code gets as its
// arguments.
type interpCodeWord struct {
	i, off int
	long   bool
	rest   int
}

// interpreterCodeWords reads the words after an interpreter with the
// grammar of inlineInterpreters: the words that hold program code, the
// source text of the option values (optRaw), and whether the interpreter
// reads its program from standard input. The floor (interpreterCode) and
// the guard (interpCodeRuns) read the same words.
func interpreterCodeWords(prog string, args []shellToken) (codes []interpCodeWord, optRaw []string, stdin bool) {
	spec := inlineInterpreters[prog]
	if prog == "deno" {
		// deno [flags] eval [flags] CODE [args]: every operand after eval
		// can be the code; with none, eval reads standard input. deno run -
		// reads standard input.
		for k, w := range args {
			switch w.value {
			case "eval":
				after, found := false, false
				for n, x := range args[k+1:] {
					if !after && x.value == "--" {
						after = true
						continue
					}
					if after || !strings.HasPrefix(x.value, "-") {
						codes = append(codes, interpCodeWord{i: k + 1 + n, rest: k + 1})
						found = true
					}
				}
				return codes, nil, !found
			case "run":
				for _, x := range args[k+1:] {
					if x.value == "-" {
						return codes, nil, true
					}
				}
				return codes, nil, false
			}
		}
		return codes, nil, false
	}
	sawCode, sawFile, info := false, false, false
	operand := func(i int) {
		// The first operand is the script (or, for awk, the program).
		if spec.firstOperandIsCode && !sawCode && !sawFile {
			codes = append(codes, interpCodeWord{i: i, rest: i + 1})
		}
	}
	for i := 0; i < len(args); i++ {
		v := args[i].value
		if args[i].unresolved && !strings.HasPrefix(v, "-") {
			r := args[i].raw
			// An option with an expanded value (awk -vh="$HOME",
			// --require="$M") still leaves the program after it.
			isOpt := len(r) > 2 && r[0] == '-' && r[1] != '-' && strings.IndexByte(spec.arg, r[1]) >= 0
			if long, _, ok := strings.Cut(strings.TrimPrefix(r, "--"), "="); ok && strings.HasPrefix(r, "--") && spec.longArg[long] {
				isOpt = true
			}
			if isOpt {
				optRaw = append(optRaw, r)
				continue
			}
			if v == "" {
				// "$X" alone: an option or the script, not known.
				return codes, optRaw, false
			}
			operand(i)
			return codes, optRaw, false
		}
		if infoOptions[v] {
			info = true
		}
		switch {
		case v == "-":
			return codes, optRaw, !sawCode && !info
		case stdinPath(v) && !spec.firstOperandIsCode && !sawCode && !sawFile:
			// The script /dev/stdin is the code on standard input.
			return codes, optRaw, !info
		case v == "--":
			if i+1 < len(args) {
				if stdinPath(args[i+1].value) && !spec.firstOperandIsCode && !sawCode && !sawFile {
					return codes, optRaw, !info
				}
				operand(i + 1)
			}
			return codes, optRaw, false
		case strings.HasPrefix(v, "--"):
			name, _, hasVal := strings.Cut(v[2:], "=")
			switch {
			case spec.longCode[name]:
				sawCode = true
				if hasVal {
					codes = append(codes, interpCodeWord{i: i, off: len(name) + 3, long: true, rest: i + 1})
				} else if i+1 < len(args) {
					i++
					codes = append(codes, interpCodeWord{i: i, rest: i + 1})
				}
			case spec.longFile[name]:
				sawFile = true
				if !hasVal && i+1 < len(args) {
					i++
				}
			case spec.longArg[name]:
				if !hasVal && i+1 < len(args) {
					i++
					optRaw = append(optRaw, args[i].raw)
				} else {
					optRaw = append(optRaw, args[i].raw)
				}
			case !hasVal && i+2 < len(args) && !strings.HasPrefix(args[i+1].value, "-") && strings.HasPrefix(args[i+2].value, "-"):
				// An option the table does not know, with a value, before
				// more options (--check-hash-based-pycs default -c CODE).
				i++
				optRaw = append(optRaw, args[i].raw)
			}
		case strings.HasPrefix(v, "-") && len(v) > 1:
			for k := 1; k < len(v); k++ {
				c := v[k]
				if strings.IndexByte(spec.code, c) >= 0 {
					sawCode = true
					rest := v[k+1:]
					// node -pe CODE: a cluster of code letters only.
					if strings.Trim(rest, spec.code) == "" && !args[i].unresolved {
						if i+1 < len(args) {
							i++
							codes = append(codes, interpCodeWord{i: i, rest: i + 1})
						}
					} else {
						// -c"open('$HOME'...)": the code is in this word.
						codes = append(codes, interpCodeWord{i: i, off: k + 1, rest: i + 1})
					}
					break
				}
				if strings.IndexByte(spec.stop, c) >= 0 {
					return codes, optRaw, false
				}
				if strings.IndexByte(spec.file, c) >= 0 {
					sawFile = true
					if k == len(v)-1 && i+1 < len(args) {
						i++
					}
					break
				}
				if strings.IndexByte(spec.arg, c) >= 0 {
					last := k == len(v)-1
					if last && (!spec.attached || strings.IndexByte(spec.nextArg, c) >= 0) && i+1 < len(args) {
						i++
						optRaw = append(optRaw, args[i].raw)
					} else {
						optRaw = append(optRaw, args[i].raw)
					}
					break
				}
			}
		default:
			operand(i)
			return codes, optRaw, false
		}
	}
	return codes, optRaw, !sawCode && !sawFile && !info
}

// homeBuiltNamesProtected returns a string literal of program code that
// names a protected path below the home directory when the same code also
// names the home directory (os.environ["HOME"]+"/.claude/hooks",
// process.env.HOME+"/.claude/settings.json"), or "". A literal that starts
// with "/" is read under the home directory as a whole path:
// "/.claude/hooks-old" does not name ~/.claude/hooks. The part of a literal
// after an interpolation (f"{home}/.claude/hooks", `${home}/...`,
// "#{Dir.home}/...", "$h/...", "%s/...") is read the same way. A literal
// without a leading "/" is read only when the code joins path parts
// (os.path.join(home, ".claude/settings.json"), Path.home() / "...").
// A path the code puts together from separate parts (join(home, ".claude",
// "hooks")), or over several lines, is not read.
func homeBuiltNamesProtected(cmd string, toks []shellToken, prefixes []string) string {
	for _, text := range inlineCodeTexts(cmd, toks) {
		if !homeSourceRe.MatchString(text) {
			continue
		}
		joins := pathJoinRe.MatchString(text)
		for _, m := range codeLiteralRe.FindAllStringSubmatch(text, -1) {
			lit := m[1] + m[2] + m[3]
			var forms []string
			if strings.HasPrefix(lit, "/") || joins {
				forms = append(forms, lit)
			}
			if k := strings.LastIndexByte(lit, '}'); k >= 0 && strings.HasPrefix(lit[k+1:], "/") {
				forms = append(forms, lit[k+1:])
			}
			if k := strings.LastIndex(lit, "%s"); k >= 0 && strings.HasPrefix(lit[k+2:], "/") {
				forms = append(forms, lit[k+2:])
			}
			if sm := varSlashRe.FindStringSubmatch(lit); sm != nil {
				forms = append(forms, sm[1])
			}
			for _, form := range forms {
				rel := strings.TrimLeft(form, "/")
				if rel == "" || strings.HasPrefix(rel, "~") || strings.Contains(form, "://") || strings.ContainsAny(rel, " \t") {
					continue
				}
				// Program code does not expand shell patterns: the
				// literal is a path as written.
				if hit, _ := matchLiteralPath("~/"+rel, prefixes); hit {
					return shortRaw(lit)
				}
			}
		}
	}
	return ""
}
