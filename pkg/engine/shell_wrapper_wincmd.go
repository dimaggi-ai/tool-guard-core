package engine

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The Windows programs that start a command: cmd /c, start, wsl, mintty
// (wrapperSpecs). Git Bash runs them as it runs any program, so a command
// such as `cmd //c bash -c TEXT` runs TEXT. winpty, which runs its
// command as given, is in wrapperSpecs as a plain wrapper.

// cmdVarRe matches a cmd.exe variable: %NAME%, and !NAME! with delayed
// expansion on (cmd /v:on).
var cmdVarRe = lazyRegexp(`%[^%\s]+%|![^!\s]+!`)

// cmdRest reads a cmd.exe call from argv[j] on. cmd looks for its switch
// /c, /k or /r anywhere in its command line, before it expands its
// variables: in a word, glued to other text (x/c, /q/c) and in a quoted
// part. It passes over all other text and switches, and runs the rest of
// the line after the first such switch; after the text of /k it reads more
// commands from standard input, and with no such switch it reads all its
// commands from there. Git Bash turns a word with a slash into a Windows
// path before cmd sees it (cmdPathWord): /c becomes C:/, and /tmp becomes
// a path under the user's folder that can hold /c, /k or /r itself. A
// switch is sure only in a word Git Bash leaves as it is (//c, which it
// writes /c); while no switch is sure, cmd may read standard input
// (cmdArgTexts reads the other places a command can start).
func cmdRest(argv []string, j int) []wrapperText {
	var out []wrapperText
	opt, sure, stdin := "argument", false, false
	for _, a := range argv[j:] {
		q := msvcrtQuote(a)
		for p := 0; p+1 < len(q); p++ {
			if l := cmdSwitchLetter(q, p); l != 0 {
				opt = "/" + string(l)
				if l == 'k' {
					stdin = true
				}
				if !cmdPathWord(a) {
					sure = true
					break
				}
			}
		}
		if sure {
			break
		}
	}
	if j < len(argv) {
		out = append(out, wrapperText{i: j, n: len(argv) - j, read: cmdArgTexts, opt: opt})
	}
	if stdin || !sure {
		out = append(out, wrapperText{stdin: true, opt: opt})
	}
	return out
}

// cmdStdinRun reports whether r is cmd.exe reading its commands from
// standard input (cmdRest).
func cmdStdinRun(r shellRun) bool {
	return r.stdin && (r.what == "cmd" || strings.HasPrefix(r.what, "cmd "))
}

// cmdStdinTexts returns what cmd.exe can run when it reads the text that
// the commands of toks write to its standard input (echo del F | cmd). Each
// command other than cmd itself is read as a line: its words as the shell
// gives them, and as they are written, which is the text of a line of a
// here-document (cmd <<EOF). Its arguments after its name and the options
// that start with - are read as a line as well: they are what echo writes
// (echo del F | cmd); for printf, its format is applied to them first
// (cmdPrintfOutput). Each of its words with a blank, an operator
// of cmd or , ; = in it is read as a line too (printf '%s\n' '"' 'del F');
// a word without them is one program name, which writes no file, unless
// it is the name of a command of cmd with its first argument (del.\F,
// cmdNameSplit). cmd's own
// here-string (cmd <<< TEXT) is read the same way, and what a process
// substitution it reads (cmd < <(echo TEXT)) writes is read as this
// function reads a pipe. Each line is read as cmd lines (cmdLineTexts),
// as written and with the escapes that printf and echo -e decode
// (cmdDecodeEscapes). A cmd command writes what its echo commands write
// (cmdEchoLines); a line of a here-document that starts with cmd is text
// like any other. cmd reads all its lines in one session, so a line
// can act on the next (cd %USERPROFILE% on one line, del .claude\F on the
// next): the lines of all the commands are also read together, in order.
func cmdStdinTexts(toks []shellToken) []string {
	var texts []string
	add := func(t string) {
		if !slices.Contains(texts, t) {
			texts = append(texts, t)
		}
	}
	addLine := func(line string) {
		for _, t := range cmdLineTexts(line) {
			add(t)
		}
		if d := cmdDecodeEscapes(line); d != line {
			for _, t := range cmdLineTexts(d) {
				add(t)
			}
		}
	}
	marked := func(t shellToken) string {
		if t.marked != "" {
			return t.marked
		}
		return t.value
	}
	var allGiven, allWritten, allArgs []string
	var heredocEnds []string // the end words of the open here-documents
	segs := splitShellSegments(toks)
	feeds := shellSegmentsFeed(toks)
	for k, seg := range segs {
		// A line of a here-document is text, not a command: it has no
		// arguments of its own and is read whole.
		body := len(heredocEnds) > 0
		if body && len(seg) > 0 && strings.TrimLeft(shellTokensText(seg), "\t") == heredocEnds[0] {
			heredocEnds = heredocEnds[1:]
		}
		for i, t := range seg {
			if t.kind == tokWord && i > 0 && seg[i-1].kind == tokRedirRead && strings.HasPrefix(seg[i-1].value, "<<") && seg[i-1].value != "<<<" {
				heredocEnds = append(heredocEnds, t.value)
			}
		}
		isCmd := false
		cw := commandWords(seg)
		w := stripCommandPrefix(cw)
		if !body && len(w) > 0 && !w[0].unresolved {
			if _, prog, ok := wrapperSpecOf(w[0].value); ok && prog == "cmd" {
				isCmd = true
			}
		}
		// The words before the name of the program (assignments, { and !,
		// and builtin, command, env and the other wrappers) are not its
		// arguments: builtin echo del F writes del F.
		before := len(cw) - len(w)
		var given, written, args []string
		options, prog, n := true, "", 0
		for i, t := range seg {
			if t.kind != tokWord {
				given = append(given, t.fd+t.value)
				written = append(written, t.fd+t.value)
				continue
			}
			given = append(given, marked(t))
			written = append(written, t.raw)
			switch w := marked(t); {
			case i > 0 && isRedirKind(seg[i-1].kind):
			case n < before:
				n++
			case n == before:
				n++
				prog = w
			case options && len(w) > 1 && w[0] == '-':
			default:
				options = false
				args = append(args, w)
			}
			op := ""
			if i > 0 && seg[i-1].kind == tokRedirRead {
				op = seg[i-1].value
			}
			if _, rest := cmdNameSplit(marked(t)); (op == "<<<" || !isCmd) && (rest != "" || strings.ContainsAny(marked(t), " \t\n\r,;=&|<>()^\"")) {
				addLine(marked(t))
			}
		}
		switch {
		case body:
			args = written
		case filepath.Base(zshCommandName(prog)) == "printf" && len(args) > 0:
			// A format the check cannot apply keeps the arguments.
			if out, ok := cmdPrintfOutput(args); ok {
				args = []string{out}
			}
		}
		// A cmd command writes to the cmd that reads the input when a pipe
		// or a process substitution takes its output (shellSegmentsFeed).
		// When it can read its input itself (in Git Bash /c can be written
		// C:/, and cmd then reads its input), its output is not its input.
		if isCmd && (feeds[k] || !slices.ContainsFunc(commandRuns(w), func(r shellRun) bool { return r.stdin })) {
			// The texts of one command are readings of the same output: the
			// session reads the first one.
			for j, l := range cmdEchoLines(w) {
				addLine(l)
				if j == 0 {
					allGiven = append(allGiven, l)
					allWritten = append(allWritten, l)
					allArgs = append(allArgs, l)
				}
			}
		} else if !isCmd {
			addLine(strings.Join(given, " "))
			addLine(strings.Join(written, " "))
			addLine(strings.Join(args, " "))
			allGiven = append(allGiven, strings.Join(given, " "))
			allWritten = append(allWritten, strings.Join(written, " "))
			allArgs = append(allArgs, strings.Join(args, " "))
		}
	}
	if len(allGiven) > 1 {
		addLine(strings.Join(allGiven, "\n"))
		addLine(strings.Join(allWritten, "\n"))
		addLine(strings.Join(allArgs, "\n"))
	}
	return texts
}

// shellSegmentsFeed tells for each segment of toks (splitShellSegments)
// whether what it writes can go to a command that reads it: a | or |& after
// it, a write to a process substitution (X > >(cmd)), or a group that holds
// it and whose output is read: a process substitution that is read
// (cmd < <(X), cat <(X) | cmd), or a subshell, { …; }, if … fi, a loop or
// case … esac with a | or |& after it ((X) | cmd, { X; } | cmd).
func shellSegmentsFeed(toks []shellToken) []bool {
	type group struct{ feeds bool }
	var open []*group
	var feeds []bool
	var members [][]*group
	isPipe := func(t shellToken) bool { return t.kind == tokSep && (t.value == "|" || t.value == "|&") }
	i := 0
	for i < len(toks) {
		if toks[i].kind == tokSep {
			switch toks[i].value {
			case "(":
				// <( opens a process substitution that the command before
				// it reads; >( one that writes elsewhere.
				open = append(open, &group{feeds: i > 0 && toks[i-1].kind == tokRedirRead})
			case ")":
				if len(open) > 0 {
					g := open[len(open)-1]
					open = open[:len(open)-1]
					if i+1 < len(toks) && isPipe(toks[i+1]) {
						g.feeds = true
					}
				}
			}
			i++
			continue
		}
		start := i
		for i < len(toks) && toks[i].kind != tokSep {
			i++
		}
		seg := toks[start:i]
		first := ""
		if seg[0].kind == tokWord {
			first = seg[0].value
		}
		switch first {
		case "{", "if", "while", "until", "for", "select", "case":
			open = append(open, &group{})
		}
		members = append(members, slices.Clone(open))
		last := seg[len(seg)-1]
		feeds = append(feeds, i < len(toks) && isPipe(toks[i]) ||
			last.kind == tokRedirWrite && i < len(toks) && toks[i].value == "(")
		switch first {
		case "}", "fi", "done", "esac":
			if len(open) > 0 {
				g := open[len(open)-1]
				open = open[:len(open)-1]
				if i < len(toks) && isPipe(toks[i]) {
					g.feeds = true
				}
			}
		}
	}
	for k, gs := range members {
		for _, g := range gs {
			feeds[k] = feeds[k] || g.feeds
		}
	}
	return feeds
}

// cmdEchoLines returns what a cmd command (cmd //c TEXT, words w) writes to
// a cmd that reads it, one text for each reading of TEXT: the arguments of
// each echo that TEXT runs, each on a line of its own (cmd //c "echo del F"
// | cmd runs del F). echo.F and the other forms with a character between
// echo and its text write the text after it. A text the check cannot read
// is a mark. cmd reading its own input writes no text here.
func cmdEchoLines(w []shellToken) []string {
	mark := string(rune(shellUnresolvedMark))
	runs := commandRuns(w)
	var lines []string
	for _, r := range runs {
		if r.stdin {
			continue
		}
		text, ok := r.markedText()
		if !ok {
			lines = append(lines, mark)
			continue
		}
		var out []string
		for _, seg := range splitShellSegments(tokenizeShellZsh(text)) {
			ws := stripCommandPrefix(commandWords(seg))
			if len(ws) == 0 || ws[0].unresolved {
				continue
			}
			name, rest := cmdNameSplit(wordMarked(ws[0]))
			if !strings.EqualFold(strings.TrimLeft(name, "@"), "echo") {
				continue
			}
			parts := []string{}
			if len(rest) > 1 {
				parts = append(parts, rest[1:])
			}
			for _, t := range ws[1:] {
				parts = append(parts, wordMarked(t))
			}
			addOut := func(l string) {
				if !slices.Contains(out, l) {
					out = append(out, l)
				}
			}
			addOut(strings.Join(parts, " "))
			// The reading of cmd splits echo.F into echo .F: the
			// character can also be the one echo removes.
			if len(rest) == 0 && len(parts) > 0 && parts[0] != "" && strings.IndexByte(`./\:+[](`, parts[0][0]) >= 0 {
				parts[0] = parts[0][1:]
				addOut(strings.Join(parts, " "))
			}
		}
		if l := strings.Join(out, "\n"); len(out) > 0 && !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
	}
	return lines
}

// cmdPrintfOutput returns what printf FORMAT ARG… writes before its escapes
// are decoded: each conversion of the format (%s, %b, %d and the others)
// writes the next argument, or nothing when none is left, as
// cmdPrintfConv writes it (printf %.3s delx writes del), a * in it
// takes an argument of its own, %% is a %, and the format is used again
// while arguments are left. ok is false when the format holds a % that is
// none of these.
func cmdPrintfOutput(args []string) (out string, ok bool) {
	if len(args) == 0 || strings.Contains(cmdPrintfConvRe.ReplaceAllLiteralString(args[0], ""), "%") {
		return "", false
	}
	format := args[0]
	locs := cmdPrintfConvRe.FindAllStringIndex(format, -1)
	rest := args[1:]
	next := func() string {
		if len(rest) == 0 {
			return ""
		}
		a := rest[0]
		rest = rest[1:]
		return a
	}
	var b strings.Builder
	for pass := 0; pass < maxPrintfPasses; pass++ {
		used := false
		last := 0
		for _, loc := range locs {
			b.WriteString(format[last:loc[0]])
			if b.Len() > maxPrintfOutputBytes {
				return "", false
			}
			m := format[loc[0]:loc[1]]
			if m == "%%" {
				b.WriteByte('%')
			} else {
				used = true
				piece, good := cmdPrintfConv(m, next)
				if !good || b.Len()+len(piece) > maxPrintfOutputBytes {
					return "", false
				}
				b.WriteString(piece)
			}
			last = loc[1]
		}
		b.WriteString(format[last:])
		if b.Len() > maxPrintfOutputBytes {
			return "", false
		}
		if !used || len(rest) == 0 {
			return b.String(), true
		}
	}
	return "", false
}

// cmdPrintfConv returns what the conversion m of a printf format (not %%)
// writes, as bash's printf writes it; next gives the next argument. A *
// takes the width or the precision from an argument. %s and %q write the
// argument, %b the argument with its escapes decoded when a precision cuts
// it (else as given: the line is also read decoded), each cut to the
// precision; %c writes the first character of the argument; the integer and
// float conversions write the number the argument holds (0 when it holds
// none, as bash writes it after its error). The text is padded with blanks
// (or zeros, for a number with the 0 flag) to the width, on the left unless
// the - flag is given. ok is false when width or precision exceeds
// maxPrintfWidth or overflows int.
func cmdPrintfConv(m string, next func() string) (string, bool) {
	spec := m[1 : len(m)-1]
	verb := m[len(m)-1]
	flags := ""
	for len(spec) > 0 && strings.IndexByte("-+ #0'", spec[0]) >= 0 {
		if spec[0] != '\'' {
			flags += spec[:1]
		}
		spec = spec[1:]
	}
	num := func(s string) (int, bool) {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, true
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return 0, false
			}
			return 0, true
		}
		if n < -maxPrintfWidth || n > maxPrintfWidth {
			return 0, false
		}
		return n, true
	}
	width, prec := 0, -1
	widthText, precText, hasPrec := strings.Cut(spec, ".")
	var good bool
	if widthText == "*" {
		width, good = num(next())
	} else {
		width, good = num(widthText)
	}
	if !good {
		return "", false
	}
	if width < 0 {
		flags += "-"
		width = -width
	}
	if hasPrec {
		if precText == "*" {
			prec, good = num(next())
		} else {
			prec, good = num(precText)
		}
		if !good {
			return "", false
		}
	}
	arg := next()
	pad := func(s string) string {
		if len(s) >= width {
			return s
		}
		if strings.Contains(flags, "-") {
			return s + strings.Repeat(" ", width-len(s))
		}
		return strings.Repeat(" ", width-len(s)) + s
	}
	cut := func(s string) string {
		if prec >= 0 && prec < len(s) {
			return s[:prec]
		}
		return s
	}
	format := "%" + flags
	if width > 0 {
		format += strconv.Itoa(width)
	}
	if prec >= 0 {
		format += "." + strconv.Itoa(prec)
	}
	switch verb {
	case 's', 'q':
		return pad(cut(arg)), true
	case 'b':
		if prec >= 0 {
			arg = cmdDecodeEscapes(arg)
		}
		return pad(cut(arg)), true
	case 'c':
		if arg == "" {
			return pad(""), true
		}
		_, size := utf8.DecodeRuneInString(arg)
		return pad(arg[:size]), true
	case 'd', 'i':
		return fmt.Sprintf(format+"d", printfInt(arg)), true
	case 'o', 'u', 'x', 'X':
		if verb == 'u' {
			verb = 'd'
		}
		return fmt.Sprintf(format+string(verb), uint64(printfInt(arg))), true
	case 'a':
		verb = 'x'
	case 'A':
		verb = 'X'
	}
	f, _ := strconv.ParseFloat(strings.TrimSpace(arg), 64)
	if c, ok := printfCharCode(arg); ok {
		f = float64(c)
	}
	return fmt.Sprintf(format+string(verb), f), true
}

// printfInt returns the number that a printf argument for an integer
// conversion holds: a decimal, an octal with a leading 0, a hex with 0x, or
// the code of the character after a leading ' or ". Like bash, it reads the
// number at the start of the argument and is 0 when there is none.
func printfInt(arg string) int64 {
	if c, ok := printfCharCode(arg); ok {
		return int64(c)
	}
	s := strings.TrimLeft(arg, " \t\n")
	neg := false
	if s != "" && (s[0] == '-' || s[0] == '+') {
		neg = s[0] == '-'
		s = s[1:]
	}
	base := 10
	switch {
	case len(s) > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'):
		base, s = 16, s[2:]
	case len(s) > 0 && s[0] == '0':
		base = 8
	}
	var v int64
	for i := 0; i < len(s); i++ {
		d := 99
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case isHexDigit(c):
			d = hexValue(c)
		}
		if d >= base {
			break
		}
		v = v*int64(base) + int64(d)
	}
	if neg {
		v = -v
	}
	return v
}

// printfCharCode returns the code of the character after the ' or " that
// starts a printf argument (printf %d "'A" writes 65).
func printfCharCode(arg string) (rune, bool) {
	if len(arg) < 2 || arg[0] != '\'' && arg[0] != '"' {
		return 0, false
	}
	r, _ := utf8.DecodeRuneInString(arg[1:])
	return r, true
}

// cmdPrintfConvRe matches a conversion of a printf format, and %%.
var cmdPrintfConvRe = lazyRegexp(`%%|%[-+ #0']*(?:[0-9]+|\*)?(?:\.(?:[0-9]*|\*))?[sbcdiouxXeEfgGaAq]`)

// cmdDecodeEscapes returns s with the escapes that printf and echo -e
// decode: \n, \r, \t and the other letter escapes, \\, an octal \NNN or
// \0NNN, a hex \xHH, a character \uHHHH or \UHHHHHHHH, and the %% of a
// printf format.
func cmdDecodeEscapes(s string) string {
	if !strings.ContainsAny(s, `\%`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+1 < len(s) && s[i+1] == '%' {
			b.WriteByte('%')
			i++
			continue
		}
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; e {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case '\\':
			b.WriteByte('\\')
		case 'x':
			n, v := 0, 0
			for ; n < 2 && i+1 < len(s) && isHexDigit(s[i+1]); n++ {
				i++
				v = v*16 + hexValue(s[i])
			}
			if n == 0 {
				b.WriteString(`\x`)
			} else {
				b.WriteByte(byte(v))
			}
		case 'u', 'U':
			// \uHHHH and \UHHHHHHHH write the character as UTF-8.
			limit := 4
			if e == 'U' {
				limit = 8
			}
			n, v := 0, 0
			for ; n < limit && i+1 < len(s) && isHexDigit(s[i+1]); n++ {
				i++
				v = v*16 + hexValue(s[i])
			}
			if n == 0 {
				b.WriteByte('\\')
				b.WriteByte(e)
			} else {
				b.WriteRune(rune(v))
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			n, v := 1, int(e-'0')
			limit := 3
			if e == '0' {
				limit = 4
			}
			for ; n < limit && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7'; n++ {
				i++
				v = v*8 + int(s[i]-'0')
			}
			b.WriteByte(byte(v))
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
		}
	}
	return b.String()
}

func hexValue(c byte) int {
	if c <= '9' {
		return int(c - '0')
	}
	return int(c|0x20-'a') + 10
}

// cmdSwitchLetter returns the letter (lower case) of the switch /c, /k or
// /r at line[p], or 0.
func cmdSwitchLetter(line string, p int) byte {
	if line[p] != '/' || p+1 >= len(line) {
		return 0
	}
	switch l := line[p+1] | 0x20; l {
	case 'c', 'k', 'r':
		return l
	}
	return 0
}

// cmdPathWord reports whether Git Bash may write the word w as a Windows
// path on a command line (msysPathStart). The path can hold any folder
// name, so a switch in w can be lost (/c becomes C:/) and a new one can
// come before the rest of w.
func cmdPathWord(w string) bool {
	return msysPathStart(w) >= 0
}

// msysPathStart returns the index of the first slash in w where a path
// that Git Bash writes as a Windows path may start, or -1. Git Bash leaves
// a word that starts with // as it is (it writes it with one slash). A
// path starts at a slash that starts the word or comes after = : , ; or
// after punctuation only, and in an option word (-I/usr, --dir=/x). This
// can count more words than Git Bash changes, which only adds readings.
func msysPathStart(w string) int {
	if strings.HasPrefix(w, "//") {
		return -1
	}
	lead := true
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c == '/' && (lead || w[0] == '-' || strings.IndexByte("=:,;", w[i-1]) >= 0) {
			return i
		}
		if c == ' ' || c == '\t' || c == '.' || c == '~' || c == '\\' || c == '_' ||
			c >= '0' && c <= '9' || (c|0x20) >= 'a' && (c|0x20) <= 'z' || c >= 0x80 {
			lead = false
		}
	}
	return -1
}

// msysPathStarts returns the index of each slash in w where a path that
// Git Bash writes as a Windows path may start (msysPathStart): the first,
// and each later one after = : , ; (a=/x:/y holds two paths).
func msysPathStarts(w string) []int {
	first := msysPathStart(w)
	if first < 0 {
		return nil
	}
	starts := []int{first}
	for i := first + 1; i < len(w); i++ {
		if w[i] == '/' && strings.IndexByte("=:,;", w[i-1]) >= 0 {
			starts = append(starts, i)
		}
	}
	return starts
}

// msysDrivePath matches a path that Git Bash writes as a drive: /c and
// /c/x become C:/ and C:/x, with no folder name before the rest.
var msysDrivePath = lazyRegexp(`^/[A-Za-z](?:/|$)`)

// cmdMaxStarts is the most places a cmd command can start at that
// cmdArgTexts reads; with more, the call is not known.
const cmdMaxStarts = 64

// cmdArgTexts reads the words that Git Bash gives cmd.exe (cmdRest): the
// line is the words joined with spaces, each quoted as msvcrtQuote writes
// it. A command starts after each /c, /k or /r in it, up to the first in a
// word Git Bash leaves as it is; and in each path Git Bash makes of a word
// (msysPathStarts) other than a drive (msysDrivePath), where the rest of
// the word follows a folder name the check cannot know: that start is read
// as the program x/ followed by the word from the start of the path, as
// written and as in the quotes that a blank in the path adds. The text
// after a switch is read as cmdStartLines gives it, each line as
// cmdLineTexts reads it. A shell expansion before the first sure switch
// can hold a switch, so a call with one is not known.
func cmdArgTexts(ws []string) ([]string, bool) {
	type start struct {
		head        string // the text of the word the command starts in
		k           int    // the words from ws[k] on follow head
		afterSwitch bool   // the start is after a switch
	}
	var starts []start
	for k, w := range ws {
		q, conv, sure := msvcrtQuote(w), cmdPathWord(w), false
		for p := 0; p+1 < len(q) && !sure; p++ {
			if q[p] == byte(shellUnresolvedMark) {
				return unknownCmdTexts(nil)
			}
			if cmdSwitchLetter(q, p) != 0 {
				starts = append(starts, start{q[p+2:], k + 1, true})
				sure = !conv
			}
		}
		if sure {
			break
		}
		if strings.ContainsRune(q, shellUnresolvedMark) {
			return unknownCmdTexts(nil)
		}
		for _, s := range msysPathStarts(w) {
			if tail := w[s:]; !msysDrivePath.MatchString(tail) {
				starts = append(starts, start{"x" + msvcrtQuote(tail), k + 1, false},
					start{"x" + msvcrtQuoteAlways(tail)[1:], k + 1, false})
			}
		}
	}
	if len(starts) > cmdMaxStarts {
		return unknownCmdTexts(nil)
	}
	var texts []string
	for _, st := range starts {
		lines := []string{st.head + cmdRestText(ws, st.k)}
		if st.afterSwitch {
			lines = cmdStartLines(ws, st.head, st.k)
		}
		for _, line := range lines {
			for _, t := range cmdLineTexts(line) {
				if !slices.Contains(texts, t) {
					texts = append(texts, t)
				}
			}
		}
	}
	return texts, true
}

// cmdMaxQuoteWords is the most words after the first that cmdStartLines
// reads in double quotes.
const cmdMaxQuoteWords = 16

// cmdRestText returns the words from ws[k] on, each after a blank and
// quoted as msvcrtQuote writes it; the words whose index is in quote are
// written in double quotes as msvcrtQuoteAlways writes them.
func cmdRestText(ws []string, k int, quote ...int) string {
	var b strings.Builder
	for i := k; i < len(ws); i++ {
		b.WriteByte(' ')
		if slices.Contains(quote, i) {
			b.WriteString(msvcrtQuoteAlways(ws[i]))
		} else {
			b.WriteString(msvcrtQuote(ws[i]))
		}
	}
	return b.String()
}

// cmdStartLines returns the lines cmd can run after a switch: head and the
// words from ws[k] on. When the text starts with a double quote, cmd
// removes the first and the last double quote of it (`cmd //c "echo x > f"`
// writes f), unless it holds just those two, with a blank and none of
// & < > ( ) @ ^ | between them, and they enclose the name of a program
// file (cmd /?). Whether a file has that name is not known, so such a text
// is read both ways. With no word after the quotes it is read both ways
// when the quotes hold no cmd variable: the program can read its standard
// input (echo del F | cmd //c "C:\sp ace\cmd.exe"), and a program name made
// of a variable is not read as one (cmd //c "echo 50% done"). Git Bash adds double quotes to a path it writes
// with a blank in it (/etc/hosts is "C:/Program Files/Git/etc/hosts"), so
// the first word, when it is the whole of the text's start, and each later
// word, when Git Bash may write them as such paths (cmdPathWord), are also
// read in double quotes, each later word alone: the quote cmd removes can
// then be another one. Quotes around a word without a blank add two
// quotes, so only the last quoted word moves the quote cmd removes. With
// more than cmdMaxQuoteWords such later words the text is a mark.
func cmdStartLines(ws []string, head string, k int) []string {
	may := func(i int) bool {
		return i >= k && i < len(ws) && cmdPathWord(ws[i]) && msvcrtQuote(ws[i]) == ws[i]
	}
	quotes := [][]int{nil}
	first := -1
	if head == "" && may(k) {
		first = k
		quotes = append(quotes, []int{first})
	}
	var later []int
	for i := k; i < len(ws); i++ {
		if may(i) && i != first {
			later = append(later, i)
		}
	}
	if len(later) > cmdMaxQuoteWords {
		return []string{string(rune(shellUnresolvedMark))}
	}
	for _, i := range later {
		quotes = append(quotes, []int{i})
		if first >= 0 {
			quotes = append(quotes, []int{first, i})
		}
	}
	var lines []string
	for _, q := range quotes {
		line := strings.TrimLeft(head+cmdRestText(ws, k, q...), " \t")
		end := strings.LastIndex(line, `"`)
		if !strings.HasPrefix(line, `"`) || end == 0 {
			lines = append(lines, line)
			continue
		}
		lines = append(lines, line[1:end]+line[end+1:])
		if inner := line[1:end]; strings.Count(line, `"`) == 2 && strings.ContainsAny(inner, " \t") &&
			!strings.ContainsAny(inner, "&<>()@^|") &&
			(strings.TrimSpace(line[end+1:]) != "" || !strings.ContainsAny(inner, "%!")) {
			lines = append(lines, line)
		}
	}
	return lines
}

// cmdTexts reads words that Git Bash gives a command line that cmd.exe
// reads (start runs `cmd /c start WORDS`): Git Bash joins the words with
// spaces and quotes a word with a blank or a double quote (msvcrtQuote).
func cmdTexts(ws []string) ([]string, bool) {
	parts := make([]string, len(ws))
	for k, w := range ws {
		parts[k] = msvcrtQuote(w)
	}
	return cmdLineTexts(strings.Join(parts, " ")), true
}

// cmdLineTexts reads a cmd.exe command line as shell texts (cmdLine). A
// cmd variable (%NAME%, !NAME!) is a mark, an expansion whose value is not
// known; cmd expands it before it reads quotes, so a value with a double
// quote can end a quoted part: a second reading ends the quoted part at
// each mark in it, and the line is also read with a double quote after
// each one mark, inside or outside a quoted part. A line of more than one
// line is also read with the values that its set commands give
// (cmdSetValues). Each reading is made for a program and for a command of
// cmd (cmdLine). cmd /c leaves a variable that is not set as it is written,
// so the operators in its name are operators (echo %&del F&% runs del F):
// the line is also read with only the names without & | < > ^ " read as
// variables. A command on either side of a | is read again by a new cmd,
// after this one has removed one level of ^ (echo a | echo b ^& del F
// runs del F): a line with | and ^ is also read with one level of ^
// removed, and with one more for each further | (echo a | (echo b | echo
// c ^^^& del F) runs del F).
//
// cmd ends a word at any space character, not only at a blank or a tab: on
// Windows 11, if 1==1<FF>P, if 1==1<U+00A0>P and if 1==1<U+3000>P run P,
// and del<U+00A0>F and del<FF>F delete F (U+200B and U+FEFF are not
// spaces there). A line with such a space is also read with each one
// written as a blank (cmdBlankSpaces).
func cmdLineTexts(line string) []string {
	texts := cmdLineReadings(line)
	if sp := cmdBlankSpaces(line); sp != line {
		for _, t := range cmdLineReadings(sp) {
			if !slices.Contains(texts, t) {
				texts = append(texts, t)
			}
		}
	}
	return texts
}

// cmdBlankSpaces writes as a blank each space character in line that cmd
// ends a word at, other than a blank, a tab and a line end: the Unicode
// spaces (unicode.IsSpace) and U+180E. Bytes that are not UTF-8 are kept.
func cmdBlankSpaces(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		r, n := utf8.DecodeRuneInString(line[i:])
		if r != ' ' && r != '\t' && r != '\n' && r != '\r' && (unicode.IsSpace(r) || r == '\u180e') {
			b.WriteByte(' ')
		} else {
			b.WriteString(line[i : i+n])
		}
		i += n
	}
	return b.String()
}

// cmdLineReadings reads one cmd.exe command line as shell texts; see
// cmdLineTexts.
func cmdLineReadings(line string) []string {
	var texts []string
	add := func(t string) {
		if !slices.Contains(texts, t) {
			texts = append(texts, t)
		}
	}
	read := func(line string) {
		ts, markInQuotes := cmdLine(line, false, false)
		builtin, _ := cmdLine(line, true, false)
		ts = append(ts, builtin...)
		if markInQuotes {
			for _, b := range []bool{false, true} {
				more, _ := cmdLine(line, b, true)
				ts = append(ts, more...)
			}
		}
		for _, t := range ts {
			add(t)
		}
	}
	// Each | can start a new cmd, so a line with n of them is also read
	// with up to n levels of ^ removed.
	var lines []string
	for _, base := range []string{line, cmdSetValues(line)} {
		if slices.Contains(lines, base) {
			continue
		}
		lines = append(lines, base)
		for l, n := base, strings.Count(base, "|"); n > 0 && strings.Contains(l, "^"); n-- {
			l = cmdUncaret(l)
			lines = append(lines, l)
		}
	}
	mark := string(rune(shellUnresolvedMark))
	for _, l := range lines {
		all := cmdVarRe.ReplaceAllLiteralString(l, mark)
		read(all)
		if plain := cmdPlainVarRe.ReplaceAllLiteralString(l, mark); plain != all {
			read(plain)
		}
		// The value of each variable can hold a double quote, which
		// starts or ends a quoted part (echo %Q% " & del F with Q=" runs
		// del F). An operator is outside quotes when the count of the
		// quotes before it is even: when the variables before it hold an
		// even count, the reading above has it outside, and when they hold
		// an odd count, the reading with one quote after one of them has.
		if !strings.Contains(all, `"`) {
			continue
		}
		var at []int
		for p := 0; p < len(all); p++ {
			if c := all[p]; c == byte(shellUnresolvedMark) || c == '%' || c == '!' {
				at = append(at, p)
			}
		}
		if len(at) > cmdMaxQuoteMarks {
			add(shellQuoteWord(mark))
			continue
		}
		for _, p := range at {
			read(all[:p+1] + `"` + all[p+1:])
		}
	}
	return texts
}

// cmdMaxQuoteMarks is the most variables of one cmd line with a double
// quote that cmdLineTexts reads each with a quote in its value; with more,
// the line is a mark.
const cmdMaxQuoteMarks = 16

// cmdSetValues returns text with each %NAME% and !NAME! replaced by the
// value that a set command on an earlier line of text gave NAME. cmd reads
// its standard input one line at a time and expands the variables of a
// line when it reads it, so set "X=& del F" on one line makes echo %X% on
// the next run del F. set NAME=VALUE ends its value at an & | < or > that
// no ^ makes plain, and removes the ^; set "NAME=VALUE" ends it at the last
// double quote of the line. set with a switch (/a, /p) is not read.
func cmdSetValues(text string) string {
	if !strings.Contains(text, "\n") || !strings.Contains(strings.ToLower(text), "set") {
		return text
	}
	vals := map[string]string{}
	lines := strings.Split(text, "\n")
	for k, l := range lines {
		if len(vals) > 0 {
			l = cmdVarRe.ReplaceAllStringFunc(l, func(v string) string {
				if val, ok := vals[strings.ToLower(v[1:len(v)-1])]; ok {
					return val
				}
				return v
			})
			lines[k] = l
		}
		s := strings.TrimLeft(strings.TrimRight(l, "\r"), " \t,;=@")
		if len(s) < 4 || !strings.EqualFold(s[:3], "set") || strings.IndexByte(" \t,;=", s[3]) < 0 {
			continue
		}
		s = strings.TrimLeft(s[3:], " \t,;=")
		var assign string
		switch {
		case strings.HasPrefix(s, "/"):
			continue
		case strings.HasPrefix(s, `"`):
			assign = s[1:]
			if e := strings.LastIndexByte(assign, '"'); e >= 0 {
				assign = assign[:e]
			}
		default:
			var b strings.Builder
			for i := 0; i < len(s) && strings.IndexByte("&|<>", s[i]) < 0; i++ {
				if s[i] == '^' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
			}
			assign = b.String()
		}
		if name, val, ok := strings.Cut(assign, "="); ok && name != "" {
			vals[strings.ToLower(name)] = val
		}
	}
	return strings.Join(lines, "\n")
}

// cmdPlainVarRe matches the cmd variables whose names hold no operator of
// cmd and no double quote (cmdLineTexts).
var cmdPlainVarRe = lazyRegexp(`%[^%\s&|<>^"]+%|![^!\s&|<>^"]+!`)

// cmdUncaret returns line with one level of ^ removed: each ^ and the
// character after it are written as that character.
func cmdUncaret(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] == '^' && i+1 < len(line) {
			i++
		}
		b.WriteByte(line[i])
	}
	return b.String()
}

// msvcrtQuote writes a word the way Git Bash puts it on the command line
// of a Windows program: in double quotes when it is empty or holds a blank
// or a double quote, with each double quote in it written \" and the
// backslashes before a double quote doubled.
func msvcrtQuote(w string) string {
	if w != "" && !strings.ContainsAny(w, " \t\n\v\"") {
		return w
	}
	return msvcrtQuoteAlways(w)
}

// msvcrtQuoteAlways writes w in double quotes as msvcrtQuote does, also
// when w needs none.
func msvcrtQuoteAlways(w string) string {
	var b strings.Builder
	b.WriteByte('"')
	bs := 0
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case '\\':
			bs++
			continue
		case '"':
			b.WriteString(strings.Repeat(`\`, 2*bs+1))
		default:
			b.WriteString(strings.Repeat(`\`, bs))
		}
		bs = 0
		b.WriteByte(w[i])
	}
	b.WriteString(strings.Repeat(`\`, 2*bs))
	b.WriteByte('"')
	return b.String()
}

// cmdMaxWords is the most words of one cmd command that cmdLine reads each
// as a place where the command can start; with more, the command is not
// known.
const cmdMaxWords = 64

// cmdLine reads a cmd.exe command line as a shell text. cmd reads a double
// quote as the start or the end of a quoted part, whatever comes before it
// (a backslash is not an escape for cmd). Outside quotes ^ makes the next
// character plain (and joins the next line to a line it ends), & | and a
// line end end a command, ( and ) do where they open or close a block
// (cmdBlockOpens), and < and > are redirections, whose file ends
// at a blank, an operator, or , ; = (the file up to the next blank or
// operator is written too). cmd gives the text of a command, with its
// quotes, to the program; the program splits it into words itself
// (msvcrtWords). A command of cmd (copy, del) splits it at blanks and at
// , ; = (cmdBuiltinWords). With builtin set the text is read as cmd reads
// its own commands, at the starts that can be one (cmdOwnStart); otherwise
// as a program reads it. Each word of the
// result is quoted, so what a shell reads in it ($, `, #, quotes) is plain
// text. A % or ! left after the cmd variables (a for variable %i, a
// delayed variable with a blank in its name), also after ^, is a mark, and
// so is a ^ at the end of the line. With closeAtMark set, a mark in a
// quoted part ends the part. markInQuotes tells whether a mark was in a
// quoted part.
//
// cmd runs a command after words of its own that are not the command:
// @, blanks and , ; = before it, a redirection (2>nul del F, moved after
// the command here), and the words of if, for ... do, call and else (if
// exist F del F). The check does not read the conditions of if and for:
// each later word of those is read as a place where the command can start
// (cmdStarts), which can only add a finding. A word with a mark in it is
// not read as a start: the value of a variable is text the check does not
// see, as in `eval "$X"`; a mark after the name of a command of cmd is
// its first argument (del+%X% F, cmdNameSplit). The words of any other command (echo del F) are
// its arguments. A command in single quotes or backquotes, as for /f runs
// it (for /f %i in ('del F')), is read again without them.
//
// The readings of one command are other ways the same command can run;
// only one of them runs. The result has a text for each choice of one
// reading per command (cmdLineChoices), so one reading is not read as a
// command that runs before another (a cd or a drive change in one, or its
// text as the input of a cmd in another).
func cmdLine(line string, builtin, closeAtMark bool) (texts []string, markInQuotes bool) {
	var b, cur strings.Builder
	var redirs []string
	var parts [][]string // the text in order: one text, or the readings of one command
	afterOp := true      // nothing written since the last operator
	mark := byte(shellUnresolvedMark)
	flush := func() {
		raw := cur.String()
		cur.Reset()
		readings := cmdStarts(raw, builtin, closeAtMark)
		if len(readings) == 0 && len(redirs) == 0 {
			return
		}
		b.WriteByte(' ')
		switch len(readings) {
		case 0:
		case 1:
			b.WriteString(readings[0])
		default:
			parts = append(parts, []string{b.String()}, readings)
			b.Reset()
		}
		for _, r := range redirs {
			b.WriteString(" " + r)
		}
		redirs = redirs[:0]
		afterOp = false
	}
	// An operator with no command before it is left out: cmd reads ( a )
	// as a block, and a shell would read a leading ; as an error.
	operator := func(op string) {
		if !afterOp {
			b.WriteString(" " + op)
			afterOp = true
		}
	}
	quoted, blocks := false, 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\n' || c == '\r' {
			flush()
			operator(";")
			quoted = false
			continue
		}
		if c == '%' || c == '!' {
			c = mark
		}
		if quoted {
			cur.WriteByte(c)
			switch {
			case c == '"':
				quoted = false
			case c == mark:
				markInQuotes = true
				if closeAtMark {
					cur.WriteByte('"')
					quoted = false
				}
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
			cur.WriteByte(c)
		case '^':
			switch {
			case i+1 >= len(line):
				cur.WriteByte(mark)
			case line[i+1] == '\n' || line[i+1] == '\r':
				// ^ at a line end joins the next line and makes its
				// first character plain (echo ^ then a line "& del F).
				i = cmdCaretLineEnd(line, i)
				if i+1 < len(line) && line[i+1] != '\n' && line[i+1] != '\r' {
					i++
					if e := line[i]; e == '%' || e == '!' || e == mark {
						cur.WriteByte(mark)
					} else {
						cur.WriteByte(e)
					}
				}
			default:
				i++
				if e := line[i]; e == '%' || e == '!' {
					cur.WriteByte(mark)
				} else {
					cur.WriteByte(e)
				}
			}
		case '(', ')':
			// ( opens a block where a command starts (cmdBlockOpens);
			// ) closes an open block, also in the words of a command
			// ((echo (a) & P) runs P on Windows 11). Elsewhere they are
			// plain text (echo a(b), $(cat f)).
			if c == '(' && !cmdBlockOpens(cur.String()) || c == ')' && blocks == 0 {
				cur.WriteByte(c)
				continue
			}
			if c == '(' {
				blocks++
			} else {
				blocks--
			}
			flush()
			operator(";")
		case '&', '|':
			flush()
			op := string(c)
			if i+1 < len(line) && line[i+1] == c {
				op += op[:1]
				i++
			}
			operator(op)
		case '<', '>':
			// A digit alone before the operator (2>nul) is the number of
			// the file, not a word of the command.
			if s := cur.String(); len(s) > 0 && s[len(s)-1] >= '0' && s[len(s)-1] <= '9' &&
				(len(s) == 1 || strings.IndexByte(" \t,;=@", s[len(s)-2]) >= 0) {
				cur.Reset()
				cur.WriteString(s[:len(s)-1])
			}
			op := string(c)
			if i+1 < len(line) && line[i+1] == '>' && c == '>' {
				op += ">"
				i++
			}
			if i+1 < len(line) && line[i+1] == '&' {
				op += "&"
				i++
			}
			target, long, next, inQuotes := cmdRedirectTarget(line, i+1, closeAtMark)
			markInQuotes = markInQuotes || inQuotes
			i = next - 1
			redirs = append(redirs, op+shellQuoteWord(target))
			if long != target {
				redirs = append(redirs, op+shellQuoteWord(long))
			}
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	parts = append(parts, []string{b.String()})
	return cmdLineChoices(parts), markInQuotes
}

// cmdMaxLineChoices is the most texts cmdLineChoices writes for one line.
const cmdMaxLineChoices = 8

// cmdLineChoices returns the texts of a line whose parts are written in
// order, each part one of its texts: a text for each choice. With more than
// cmdMaxLineChoices choices it returns one text, with the readings of each
// command in a { …; } group: each of them is read, also as a command that
// runs before another, which can only add a finding.
func cmdLineChoices(parts [][]string) []string {
	n := 1
	for _, p := range parts {
		n *= len(p)
		if n > cmdMaxLineChoices {
			var b strings.Builder
			for _, p := range parts {
				if len(p) == 1 {
					b.WriteString(p[0])
				} else {
					b.WriteString("{ " + strings.Join(p, "; ") + "; }")
				}
			}
			return []string{strings.TrimLeft(b.String(), " ")}
		}
	}
	texts := []string{""}
	for _, p := range parts {
		var next []string
		for _, t := range texts {
			for _, r := range p {
				next = append(next, t+r)
			}
		}
		texts = next
	}
	for i, t := range texts {
		texts[i] = strings.TrimLeft(t, " ")
	}
	return texts
}

// cmdCaretLineEnd returns the index of the last character of the line end
// (\n, \r\n or \r) that follows the ^ at line[i].
func cmdCaretLineEnd(line string, i int) int {
	i++
	if line[i] == '\r' && i+1 < len(line) && line[i+1] == '\n' {
		i++
	}
	return i
}

// cmdBlockOpens reports whether a ( after the text cur of a cmd command
// opens a block: the ( is where a command starts. That is when cur is
// empty but for @ and the blanks and , ; = before a command, after else or
// do and the start of a command (for %i in (a) do (echo %i)), after the
// condition of an if (if exist F (del F)), and in the words of a for. A (
// glued to the end of a word is part of the word (if exist a(b) del F,
// do(del F)), but a word of @ alone before the ( is not: for %i in (1) do
// @(del F) deletes F on Windows 11. In the condition of an if a ( is text,
// and so it is in the words of another command: on Windows 11
// if not (a)==rem P runs P, and if 1==1 echo (P) only writes (P).
func cmdBlockOpens(cur string) bool {
	cur = strings.TrimLeft(cur, " \t,;=@")
	if cur == "" {
		return true
	}
	if t := strings.TrimRight(cur, "@"); t != cur && strings.IndexByte(" \t,;=", t[len(t)-1]) >= 0 {
		cur = t
	}
	if strings.IndexByte(" \t,;=", cur[len(cur)-1]) < 0 {
		return false
	}
	name := strings.ToLower(cur)
	if k := strings.IndexAny(name, " \t,;=/"); k >= 0 {
		name = name[:k]
	}
	switch name {
	case "for":
		return true
	case "else", "do":
		return cmdBlockOpens(cur[len(name):])
	case "if":
		// The ( opens a block when cmdIfCommand reads it after the
		// condition, not as a word of it.
		text, ok := cmdIfCommand("if " + cur[2:] + "(")
		return ok && strings.HasSuffix(text, "(") && cmdBlockOpens(text[:len(text)-1])
	}
	return false
}

// cmdStarts returns the readings of the text of one cmd command (cmdLine):
// the words from each word on that can be the start of the command, each
// reading a quoted shell command. The command starts at its first word;
// after call, else or do (a ( ) group of for ends before do), at the next
// word; after if or for, at any later word
// without a mark (cmdLine), and at the command an if runs (cmdIfCommand),
// with a mark or without. @ and the blanks and , ; = before the command
// are left out. Text in single quotes or backquotes is read again without
// them, as a cmd line of its own. With more than cmdMaxWords words the
// reading is a mark.
func cmdStarts(raw string, builtin, closeAtMark bool) []string {
	raw = strings.TrimLeft(raw, " \t,;=@")
	var readings []string
	add := func(r string) {
		if r != "" && !slices.Contains(readings, r) {
			readings = append(readings, r)
		}
	}
	addWords := func(s string) {
		var words []string
		var offs []int
		if builtin {
			words, offs = cmdBuiltinSplit(s)
		} else {
			words = msvcrtWords(s)
		}
		if len(words) > cmdMaxWords {
			add(shellQuoteWord(string(rune(shellUnresolvedMark))))
			return
		}
		// from reads the command that starts at words[i]; cond is true for
		// a word of an if or for condition.
		from := func(i int, cond bool) {
			// cmd reads the words of its own commands; a program gets the
			// text from its name on and reads its words itself
			// (cmdProgramLines): bash -c "echo \"$HOME\"" gives bash the
			// word echo "$HOME", not echo /$HOME/, and call,bash -c "…"
			// runs bash -c "…". In a condition, a reading whose program
			// name has a mark in it is not read, as a word with a mark is
			// not a start there (below): if \"%1\"==\"\" echo usage gives
			// the word \ the program name "%1"=="".
			if builtin && !cmdOwnStart(words[i]) {
				for _, line := range cmdProgramLines(s[offs[i]:]) {
					for _, r := range cmdStarts(line, false, closeAtMark) {
						if !cond || !strings.ContainsRune(quotedFirstWord(r), shellUnresolvedMark) {
							add(r)
						}
					}
				}
				return
			}
			quoted := make([]string, len(words)-i)
			for k, w := range words[i:] {
				quoted[k] = shellQuoteWord(w)
			}
			if w := strings.TrimLeft(words[i], "@"); w != "" {
				quoted[0] = shellQuoteWord(w)
				// cmd runs a word that starts with the name of one of
				// its commands as that command, before it looks for a
				// program (echo+%X% is echo), in both readings.
				if name, rest := cmdNameSplit(w); rest != "" {
					quoted[0] = shellQuoteWord(name) + " " + shellQuoteWord(rest)
				}
			}
			add(strings.Join(quoted, " "))
			// A program path can hold blanks: cmd reads a quoted name to
			// its closing quote, and looks for C:\sp ace\x.exe when
			// C:\sp is no file (checked on Windows 11). At the start of
			// the command each longer name the words make is also read
			// as the program; a quoted name ends at its closing quote. A
			// name that reaches a word with a mark is a program the check
			// cannot know, unless the name before it names a program file
			// (C:\x.exe %X%): cmd runs that file.
			first := strings.TrimLeft(words[i], "@")
			if i > 0 || !strings.ContainsAny(first, `\/:"`) || strings.Trim(first, `\/"`) == "" {
				return
			}
			name := first
			for j := i + 1; j < len(words); j++ {
				if strings.HasPrefix(first, `"`) && strings.Count(name, `"`)%2 == 0 {
					break
				}
				if strings.ContainsRune(words[j], shellUnresolvedMark) {
					if !cmdProgramFile(strings.ReplaceAll(name, `"`, "")) {
						add(shellQuoteWord(string(rune(shellUnresolvedMark))))
					}
					break
				}
				name += " " + words[j]
				add(strings.Join(append([]string{shellQuoteWord(strings.ReplaceAll(name, `"`, ""))}, quoted[j-i+1:]...), " "))
			}
		}
		for i := 0; i < len(words); i++ {
			// A word of @ alone is not the command: for %i in (1) do @
			// del F deletes F (Windows 11).
			if words[i] != "" && strings.Trim(words[i], "@") == "" {
				continue
			}
			from(i, false)
			name, _ := cmdNameSplit(strings.TrimLeft(words[i], "@"))
			name, _, _ = strings.Cut(strings.ToLower(name), "/")
			switch name {
			case "call", "else", "do":
				continue
			case "if", "for":
				for j := i + 1; j < len(words); j++ {
					name := words[j]
					if builtin {
						name, _ = cmdNameSplit(strings.TrimLeft(name, "@"))
					}
					if !strings.ContainsRune(name, shellUnresolvedMark) {
						from(j, true)
					}
				}
			}
			break
		}
	}
	addWords(raw)
	// The command an if runs is read from its own start, also when a mark
	// is there (if 1==1 %X% F): the value of the variable is the program.
	if text, ok := cmdIfCommand(raw); ok {
		for _, r := range cmdStarts(text, builtin, closeAtMark) {
			add(r)
		}
	}
	if inner := strings.Trim(strings.TrimRight(raw, " \t"), "'`"); inner != strings.TrimRight(raw, " \t") {
		addWords(inner)
		// Each text is one reading of the command; a text with more than
		// one command runs them in order.
		ts, _ := cmdLine(inner, builtin, closeAtMark)
		for _, t := range ts {
			add(t)
		}
	}
	return readings
}

// cmdIfCommand returns the text of the command that an if at the start of
// the cmd command raw runs, after the words call, else and do before the if
// (for %i in (a) do if 1==1 %i F): if [/i] [not] followed by exist,
// defined, errorlevel or cmdextversion and one word, by A==B (with or
// without blanks around ==), or by A OP B with OP one of EQU NEQ LSS LEQ
// GTR GEQ. ok is false when raw starts with no if of these forms.
//
// The grammar follows Windows 11 runs. Blanks, , ; and = before a word are
// passed over, and a word ends at a blank, , ; or = outside double quotes
// (if==1==1 P, if exist == . P, do==if 1==1 P and if,exist,F,P run P;
// if 1 EQU 1==x P and if exist .==x P run x). The only exception is an
// operand glued to the == after A: it runs to a blank, , or ;, = included
// (if not 1==1==x P, if not x=== P and if not 1 ==1=x P run P, while
// if not 1 == 1==x P and if not 1==1,=x P do not). A word of @ alone and an
// @ before call, else, do and if are passed over (do @ if 1==1 P); an @
// before a later word is part of it (if @not == @not P runs P).
func cmdIfCommand(raw string) (text string, ok bool) {
	const blanks = " \t,;"
	next := func(i int) (string, int) {
		for i < len(raw) && strings.IndexByte(blanks+"=", raw[i]) >= 0 {
			i++
		}
		start, quoted := i, false
		for ; i < len(raw); i++ {
			switch {
			case raw[i] == '"':
				quoted = !quoted
			case !quoted && strings.IndexByte(blanks+"=", raw[i]) >= 0:
				return raw[start:i], i
			}
		}
		return raw[start:i], i
	}
	lead := func(w string) string { return strings.ToLower(strings.TrimLeft(w, "@")) }
	w, end := next(0)
	for (lead(w) == "call" || lead(w) == "else" || lead(w) == "do" || lead(w) == "") && end < len(raw) {
		w, end = next(end)
	}
	if lead(w) != "if" {
		return "", false
	}
	w, end = next(end)
	if strings.ToLower(w) == "/i" {
		w, end = next(end)
	}
	if strings.ToLower(w) == "not" {
		w, end = next(end)
	}
	switch strings.ToLower(w) {
	case "exist", "defined", "errorlevel", "cmdextversion":
		_, end = next(end)
		return raw[end:], true
	}
	i := end
	for i < len(raw) && strings.IndexByte(blanks, raw[i]) >= 0 {
		i++
	}
	if strings.HasPrefix(raw[i:], "==") {
		i += 2
		if i < len(raw) && strings.IndexByte(blanks, raw[i]) < 0 {
			quoted := false
			for ; i < len(raw); i++ {
				if raw[i] == '"' {
					quoted = !quoted
				} else if !quoted && strings.IndexByte(blanks, raw[i]) >= 0 {
					break
				}
			}
			return raw[i:], true
		}
		_, end = next(i)
		return raw[end:], true
	}
	op, end := next(end)
	if cmdIfOps[strings.ToUpper(op)] {
		_, end = next(end)
		return raw[end:], true
	}
	return "", false
}

// cmdProgramFile tells whether name ends in an extension that cmd runs as
// a program file (.exe, .com, .bat, .cmd).
func cmdProgramFile(name string) bool {
	switch strings.ToLower(filepath.Ext(strings.ReplaceAll(name, `\`, "/"))) {
	case ".exe", ".com", ".bat", ".cmd":
		return true
	}
	return false
}

// cmdIfOps are the comparison words of cmd's if.
var cmdIfOps = map[string]bool{"EQU": true, "NEQ": true, "LSS": true, "LEQ": true, "GTR": true, "GEQ": true}

// cmdInternalNames are the commands that cmd runs itself.
var cmdInternalNames = map[string]bool{
	"assoc": true, "break": true, "call": true, "cd": true, "chdir": true,
	"cls": true, "color": true, "copy": true, "date": true, "del": true,
	"dir": true, "dpath": true, "echo": true, "endlocal": true, "erase": true,
	"exit": true, "for": true, "ftype": true, "goto": true, "if": true,
	"keys": true, "md": true, "mkdir": true, "mklink": true, "move": true,
	"path": true, "pause": true, "popd": true, "prompt": true, "pushd": true,
	"rd": true, "rem": true, "ren": true, "rename": true, "rmdir": true,
	"set": true, "setlocal": true, "shift": true, "start": true, "time": true,
	"title": true, "type": true, "ver": true, "verify": true, "vol": true,
}

// cmdOwnStart tells whether a command that starts with the word w of
// cmdBuiltinWords can be a command of cmd: its name is one (cmdNameSplit),
// or a mark in it is a name the check cannot know.
func cmdOwnStart(w string) bool {
	w = strings.TrimLeft(w, "@")
	if strings.ContainsRune(w, shellUnresolvedMark) {
		return true
	}
	name, _ := cmdNameSplit(w)
	return cmdInternalNames[strings.ToLower(name)]
}

// cmdNameSplit splits a word of cmdBuiltinWords that starts with the name
// of a command of cmd and goes on with one of . / \ : + [ ] ( into the
// name and the rest: cmd ends the name of its
// own commands there and runs the command with the rest as its first
// argument (del.\F deletes .\F, del\dir\F deletes \dir\F). Other words
// are returned whole, with an empty rest: cmd looks up a program by the
// whole word (git.exe).
func cmdNameSplit(w string) (name, rest string) {
	k := strings.IndexAny(w, `./\:+[](`)
	if k <= 0 || !cmdInternalNames[strings.ToLower(w[:k])] {
		return w, ""
	}
	return w[:k], w[k:]
}

// cmdRedirectTarget returns the file of a cmd redirection whose text starts
// at line[i] (after blanks and , ; =, which cmd skips there: echo hi >, F
// writes F), without its quotes and with a backslash read
// as a slash, and the index after it. The file ends at a blank, an
// operator, a line end or , ; = outside quotes; long is the file read up
// to a blank or an operator only. A mark in a quoted part is read as
// cmdLine reads it: markInQuotes tells there was one, and with closeAtMark
// set it ends the part (<"%Q% & del F, with a double quote in Q).
func cmdRedirectTarget(line string, i int, closeAtMark bool) (target, long string, next int, markInQuotes bool) {
	for i < len(line) && strings.IndexByte(" \t,;=", line[i]) >= 0 {
		i++
	}
	var b strings.Builder
	mark := byte(shellUnresolvedMark)
	quoted, short, end := false, -1, -1
	for ; i < len(line); i++ {
		c := line[i]
		if c == '\n' || c == '\r' {
			break
		}
		if c == '"' {
			quoted = !quoted
			continue
		}
		if !quoted {
			if strings.IndexByte(" \t&|()<>", c) >= 0 {
				break
			}
			if strings.IndexByte(",;=", c) >= 0 && short < 0 {
				short, end = b.Len(), i
			}
			if c == '^' && i+1 < len(line) {
				if line[i+1] == '\n' || line[i+1] == '\r' {
					i = cmdCaretLineEnd(line, i)
					if i+1 >= len(line) || line[i+1] == '\n' || line[i+1] == '\r' {
						continue
					}
				}
				i++
				c = line[i]
			}
		}
		switch {
		case c == '%' || c == '!' || c == mark:
			c = mark
			if quoted {
				markInQuotes = true
				quoted = !closeAtMark
			}
		case c == '\\':
			c = '/'
		}
		b.WriteByte(c)
	}
	long = b.String()
	if short < 0 {
		return long, long, i, markInQuotes
	}
	return long[:short], long, end, markInQuotes
}

// msvcrtWords splits a command line into words as a program built with the
// Microsoft C runtime does: blanks end a word outside double quotes; 2n
// backslashes before a double quote are n backslashes and the quote starts
// or ends a quoted part, 2n+1 are n backslashes and a plain quote; "" in a
// quoted part is a plain quote; other backslashes are plain.
func msvcrtWords(s string) []string {
	var words []string
	var cur strings.Builder
	have, quoted := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			n := 0
			for i < len(s) && s[i] == '\\' {
				n++
				i++
			}
			if i < len(s) && s[i] == '"' {
				cur.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					cur.WriteByte('"')
					have = true
					continue
				}
				i-- // the quote is read next
			} else {
				cur.WriteString(strings.Repeat(`\`, n))
				i--
			}
			have = true
		case c == '"':
			have = true
			if quoted && i+1 < len(s) && s[i+1] == '"' {
				cur.WriteByte('"')
				i++
				continue
			}
			quoted = !quoted
		case !quoted && (c == ' ' || c == '\t'):
			if have {
				words = append(words, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
			have = true
		}
	}
	if have {
		words = append(words, cur.String())
	}
	return words
}

// cmdBuiltinWords splits a command line into words as cmd reads its own
// commands: at blanks and , ; = outside double quotes, with the command
// name also ending at a slash after its first character (copy/y). The
// command name and a switch are also ended at a double quote (del"F",
// del/q"F"). On Windows 11 cmd does not run those two forms (del"F" is not
// a command it knows), so this reading can only add a finding. The quotes
// are removed and a backslash is read as a slash.
func cmdBuiltinWords(s string) []string {
	words, _ := cmdBuiltinSplit(s)
	return words
}

// cmdBuiltinSplit returns the words of cmdBuiltinWords and the index in s
// where each word starts.
func cmdBuiltinSplit(s string) (words []string, starts []int) {
	var cur strings.Builder
	have, quoted := false, false
	end := func() {
		if have {
			words = append(words, cur.String())
			cur.Reset()
			have = false
		}
	}
	// begin marks the start of a word at s[i] when no word is open.
	begin := func(i int) {
		if !have {
			starts = append(starts, i)
			have = true
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			if !quoted && have && (len(words) == 0 || strings.HasPrefix(cur.String(), "/")) {
				end()
			}
			quoted = !quoted
			begin(i)
		case !quoted && strings.IndexByte(" \t,;=", c) >= 0:
			end()
		case !quoted && c == '/' && len(words) == 0 && have:
			end()
			begin(i)
			cur.WriteByte(c)
		case c == '\\':
			begin(i)
			cur.WriteByte('/')
		default:
			begin(i)
			cur.WriteByte(c)
		}
	}
	end()
	return words, starts
}

// cmdProgramLines returns the command lines that cmd gives a program whose
// command starts with the text t (cmd looks the program up by the name
// before the first blank, , ; = / or ( and writes a blank after that name:
// argv,a b gives the program argv ,a b; checked on Windows 11), and t
// itself (a path such as C:/x/prog.exe is looked up whole). Double quotes
// are part of the name and the marks in them are not cuts: "argv.exe",a and
// arg"v.exe",a run argv.exe with the arguments , and a.
func cmdProgramLines(t string) []string {
	t = strings.TrimLeft(t, "@")
	lines := []string{t}
	quoted := false
	for k := 0; k < len(t); k++ {
		switch c := t[k]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == ' ' || c == '\t':
			return lines
		case strings.IndexByte(",;=/(", c) >= 0:
			if k > 0 {
				lines = append(lines, t[:k]+" "+t[k:])
			}
			return lines
		}
	}
	return lines
}

// quotedFirstWord returns the first word of a text that starts with a word
// as shellQuoteWord writes it, or "" for any other text.
func quotedFirstWord(t string) string {
	if !strings.HasPrefix(t, "'") {
		return ""
	}
	var b strings.Builder
	for i := 1; i < len(t); i++ {
		if t[i] != '\'' {
			b.WriteByte(t[i])
			continue
		}
		if !strings.HasPrefix(t[i:], `'\''`) {
			break
		}
		b.WriteByte('\'')
		i += 3
	}
	return b.String()
}

// startSwitches are the switches of start: true when the switch takes the
// next word.
var startSwitches = map[string]bool{
	"wait": false, "b": false, "min": false, "max": false, "i": false, "low": false, "normal": false,
	"high": false, "realtime": false, "abovenormal": false, "belownormal": false, "separate": false,
	"shared": false, "d": true, "node": true, "affinity": true, "machine": true,
}

// startSkipSwitches returns the index of the first word from argv[k] on
// that is not a switch of start. A word with a slash that is not one of
// startSwitches (/bin/bash) is the command. /dDIR is the switch /d with its
// directory glued to it; with slashDir false, a /d word with a slash in DIR
// (/dC:/x, /dev/x) is read as the command instead.
func startSkipSwitches(argv []string, k int, slashDir bool) int {
	for k < len(argv) && strings.HasPrefix(argv[k], "/") {
		sw := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(argv[k], "/"), "/"))
		takes, ok := startSwitches[sw]
		switch {
		case ok:
		case strings.HasPrefix(sw, "d") && (slashDir || !strings.Contains(sw, "/")):
		default:
			return k
		}
		k++
		if takes {
			k++
		}
	}
	return k
}

// startRest reads a call of Git Bash's start, which runs `cmd //c start
// ARGS`. The switches of start (startSwitches) take no word, except /d
// DIR, /node N, /affinity MASK and /machine ARCH; Git Bash writes them as
// //wait too. start reads its first word as the window title when it is
// quoted: Git Bash quotes an empty word and a word with a blank or a
// double quote, and may write a path word in quotes (cmdPathWord), so such
// a word before the command is a title; a path word is also read as the
// command. The rest is the command, read as cmd reads it (cmdTexts). A /d
// word with a slash in its directory is read both as the switch and as the
// command (startSkipSwitches). cmd reads the whole of ARGS as its command
// line, so an operator in a switch or the title ends the start command
// (start /d "x|del F" prog runs del F): ARGS are also read as the line of
// a command that runs nothing (startLineTexts).
func startRest(argv []string, j int) []wrapperText {
	var out []wrapperText
	at := func(k int) {
		if k >= len(argv) {
			return
		}
		for _, o := range out {
			if o.i == k {
				return
			}
		}
		out = append(out, wrapperText{i: k, n: len(argv) - k, read: cmdTexts, opt: "command"})
	}
	for _, slashDir := range []bool{true, false} {
		k := startSkipSwitches(argv, j, slashDir)
		if k < len(argv) && (argv[k] == "" || strings.ContainsAny(argv[k], " \t\"")) {
			k = startSkipSwitches(argv, k+1, slashDir) // after the title
		}
		at(k)
		if k < len(argv) && cmdPathWord(argv[k]) {
			at(startSkipSwitches(argv, k+1, slashDir)) // after a path title
		}
	}
	if j < len(argv) {
		out = append(out, wrapperText{i: j, n: len(argv) - j, read: startLineTexts, opt: "command"})
	}
	return out
}

// startLineTexts reads the words that Git Bash gives start as a cmd line
// whose first command, the start command itself, is read as an echo that
// runs nothing: what the line runs is read after its operators
// (startRest).
func startLineTexts(ws []string) ([]string, bool) {
	return cmdTexts(append([]string{"echo"}, ws...))
}

// wslValueOpts are the wsl options that take the next word.
var wslValueOpts = map[string]bool{
	"-d": true, "--distribution": true, "-u": true, "--user": true, "--cd": true,
	"--shell-type": true, "--distribution-id": true,
}

// wslOwnOpts are the wsl options that manage the distributions and run no
// command.
var wslOwnOpts = map[string]bool{
	"--install": true, "--uninstall": true, "--list": true, "-l": true, "--shutdown": true,
	"--terminate": true, "-t": true, "--set-default": true, "-s": true, "--set-version": true,
	"--set-default-version": true, "--import-in-place": true,
	"--unregister": true, "--mount": true, "--unmount": true, "--update": true, "--status": true,
	"--version": true, "-v": true, "--help": true, "--manage": true,
}

// wslWriteOpts are the wsl options that write a file: the index of the
// written word after the option. --export DIST FILE writes FILE, --import
// DIST DIR FILE makes DIR.
var wslWriteOpts = map[string]int{"--export": 2, "--import": 2}

// wslRest reads a wsl call from argv[j] on. wsl -e CMD… (--exec) runs CMD
// with its arguments; the words after -- or after the options are joined
// with spaces and run by the default shell of the distribution
// (wslTexts). An option the grammar does not know is read as a program
// the check cannot know. The options of wslOwnOpts run nothing; those of
// wslWriteOpts write a file. With no command, and with --debug-shell, a
// shell reads its commands from standard input. --cd DIR, and ~ before
// the command (wsl ~), run the command in DIR or in the home folder: its
// text is read after cd DIR (shellCdPrefix).
func wslRest(argv []string, j int) []wrapperText {
	cd := "" // cd DIR && , for the folder the command runs in
	for k := j; k < len(argv); k++ {
		a := argv[k]
		switch {
		case a == "-e" || a == "--exec":
			if k+1 < len(argv) {
				return []wrapperText{{i: k + 1, n: len(argv) - k - 1, read: wslTextsIn(false, cd), opt: a}}
			}
			return nil
		case a == "--":
			if k+1 < len(argv) {
				return []wrapperText{{i: k + 1, n: len(argv) - k - 1, read: wslTextsIn(true, cd), opt: a}}
			}
			return []wrapperText{{stdin: true, opt: a}}
		case a == "--debug-shell":
			return []wrapperText{{stdin: true, opt: a}}
		case a == "--cd":
			if k+1 < len(argv) {
				cd = shellCdPrefix(argv[k+1])
			}
			k++
		case a == "~":
			cd = shellCdPrefix(a)
		case wslValueOpts[a]:
			k++
		case a == "--system":
		case wslOwnOpts[a]:
			return nil
		case wslWriteOpts[a] > 0:
			if w := k + wslWriteOpts[a]; w < len(argv) {
				return []wrapperText{{i: w, read: writtenFileTexts, opt: a}}
			}
			return nil
		case strings.HasPrefix(a, "-"):
			return []wrapperText{{i: k, read: unknownCmdTexts, opt: a}}
		default:
			return []wrapperText{{i: k, n: len(argv) - k, read: wslTextsIn(true, cd), opt: "command"}}
		}
	}
	return []wrapperText{{stdin: true}}
}

// shellCdPrefix returns the text cd dir && , which runs what follows in
// dir. ~ and a dir that starts with ~/ stay the home folder; any other dir
// is quoted.
func shellCdPrefix(dir string) string {
	switch {
	case dir == "~":
		return "cd ~ && "
	case strings.HasPrefix(dir, "~/"):
		return "cd ~/" + shellQuoteWord(dir[2:]) + " && "
	}
	return "cd " + shellQuoteWord(dir) + " && "
}

// wslMount matches /mnt/<letter> as a whole path part: in a distribution
// it is the Windows drive <letter>. Linux reads // as / and /./ as /, so
// /mnt//c/ and /mnt/./c/ are the drive too.
var wslMount = lazyRegexp(`/+mnt(?:/+\.)*/+[A-Za-z](?:/|\b)`)

// wslTexts reads the words wsl runs: joined with spaces (space) or as the
// words of a command. Each text is also read with /mnt/<letter> as the
// Windows drive <LETTER>:/, so a path under the drive names the same file
// as its Windows path.
func wslTexts(space bool) wrapperReader { return wslTextsIn(space, "") }

// wslTextsIn is wslTexts for a command run after cd, a shellCdPrefix text
// or "".
func wslTextsIn(space bool, cd string) wrapperReader {
	return func(ws []string) ([]string, bool) {
		var text string
		if space {
			text = strings.Join(ws, " ")
		} else {
			if strings.ContainsRune(ws[0], shellUnresolvedMark) {
				return nil, false
			}
			quoted := make([]string, len(ws))
			for k, w := range ws {
				quoted[k] = shellQuoteWord(w)
			}
			text = strings.Join(quoted, " ")
		}
		text = cd + text
		texts := []string{text}
		if m := wslMount.ReplaceAllStringFunc(text, func(s string) string {
			s = strings.TrimSuffix(s, "/")
			return strings.ToUpper(s[len(s)-1:]) + ":/"
		}); m != text {
			texts = append(texts, m)
		}
		return texts, true
	}
}

// minttyValueShort are the short mintty options that take a value: glued
// to the letter or the next word.
const minttyValueShort = "chilopstTBRw"

// minttyValueLong are the long mintty options that take the next word
// when no value is glued with "=".
var minttyValueLong = map[string]bool{
	"--config": true, "--hold": true, "--icon": true, "--log": true, "--option": true,
	"--position": true, "--size": true, "--title": true, "--Title": true, "--Border": true,
	"--Report": true, "--window": true, "--class": true, "--dir": true, "--configdir": true,
	"--loadconfig": true, "--tabbar": true, "--trace": true,
}

// minttyFlagLong are the long mintty options that take no word.
var minttyFlagLong = map[string]bool{
	"--utmp": true, "--daemon": true, "--nodaemon": true, "--nopin": true, "--wsl": true,
	"--store-taskbar-properties": true, "--nortl": true, "--rtl": true, "--horbar": true,
}

// minttyRest reads a mintty call from argv[j] on: -e CMD… (--exec) runs
// CMD, and so does the first word after the options; - alone starts a
// login shell. mintty writes the file of -l FILE (--log) and --trace
// FILE, read as a file a text writes (writtenFileTexts). An option the
// grammar does not know, and a word after -, is read as a program the
// check cannot know.
func minttyRest(argv []string, j int) []wrapperText {
	var out []wrapperText
	for k := j; k < len(argv); k++ {
		a := argv[k]
		name, _, glued := strings.Cut(a, "=")
		switch {
		case a == "-e" || a == "--exec":
			if k+1 < len(argv) {
				return append(out, wrapperText{i: k + 1, n: len(argv) - k - 1, opt: a})
			}
			return out
		case a == "-":
			if k+1 < len(argv) {
				return append(out, wrapperText{i: k + 1, read: unknownCmdTexts, opt: a})
			}
			return out
		case a == "-H" || a == "--help" || a == "-V" || a == "--version":
			return out
		case a == "--":
			if k+1 < len(argv) {
				return append(out, wrapperText{i: k + 1, n: len(argv) - k - 1, opt: a})
			}
			return out
		case name == "--log" || name == "--trace":
			switch {
			case glued:
				out = append(out, wrapperText{i: k, off: len(name) + 1, read: writtenFileTexts, opt: name})
			case k+1 < len(argv):
				k++
				out = append(out, wrapperText{i: k, read: writtenFileTexts, opt: name})
			}
		case name == "--option":
			switch {
			case glued:
				out = append(out, minttyOptionTexts(argv, k, len(name)+1, name)...)
			case k+1 < len(argv):
				k++
				out = append(out, minttyOptionTexts(argv, k, 0, name)...)
			}
		case strings.HasPrefix(a, "-o"):
			switch {
			case len(a) > 2:
				out = append(out, minttyOptionTexts(argv, k, 2, "-o")...)
			case k+1 < len(argv):
				k++
				out = append(out, minttyOptionTexts(argv, k, 0, "-o")...)
			}
		case strings.HasPrefix(a, "--") && (minttyFlagLong[name] || glued && minttyValueLong[name]):
		case strings.HasPrefix(a, "--WSL"):
		case strings.HasPrefix(a, "--") && minttyValueLong[a]:
			k++
		case len(a) >= 2 && a[0] == '-' && a[1] != '-':
			switch {
			case a == "-u" || a == "-D":
			case a[1] == 'l' && len(a) > 2:
				out = append(out, wrapperText{i: k, off: 2, read: writtenFileTexts, opt: "-l"})
			case a == "-l":
				if k+1 < len(argv) {
					k++
					out = append(out, wrapperText{i: k, read: writtenFileTexts, opt: a})
				}
			case strings.ContainsRune(minttyValueShort, rune(a[1])):
				if len(a) == 2 {
					k++
				}
			default:
				return append(out, wrapperText{i: k, read: unknownCmdTexts, opt: a})
			}
		case strings.HasPrefix(a, "-"):
			return append(out, wrapperText{i: k, read: unknownCmdTexts, opt: a})
		default:
			return append(out, wrapperText{i: k, n: len(argv) - k, opt: "command"})
		}
	}
	return out
}

// minttyOptionTexts reads the value of mintty -o NAME=VALUE (--option),
// argv[i] from byte off on: the option Log (in any letter case) names the
// file mintty writes its log to, as -l FILE does.
func minttyOptionTexts(argv []string, i, off int, opt string) []wrapperText {
	name, _, ok := strings.Cut(argv[i][off:], "=")
	if !ok || !strings.EqualFold(name, "log") {
		return nil
	}
	return []wrapperText{{i: i, off: off + len(name) + 1, read: writtenFileTexts, opt: opt + " " + name}}
}

// writtenFileTexts reads a file that a launcher writes (mintty -l FILE,
// wsl --export DIST FILE) as a text that writes it. - is standard output.
func writtenFileTexts(ws []string) ([]string, bool) {
	if ws[0] == "" || ws[0] == "-" {
		return nil, true
	}
	return []string{": > " + launchedWord(ws[0])}, true
}

// unknownCmdTexts reads a launcher word that the grammar does not know
// (cmd ARG before /c, wsl --new-option) as a program the check cannot know:
// what the launcher does with it is not known, so the check denies it.
func unknownCmdTexts([]string) ([]string, bool) {
	return []string{string(rune(shellUnresolvedMark))}, true
}
