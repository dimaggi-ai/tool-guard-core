package engine

import (
	"strings"
)

// perlTexts reads perl code for the shell texts it runs: the literal
// command of system, exec, readpipe, qx and backticks, the command of an
// open on a pipe, and the code of eval STRING read again. ok is false when
// the code runs a command the reader cannot read (an interpolated string, a
// variable, an indirect object), opens a file whose mode it cannot read,
// or holds an expansion the guard cannot read outside a literal.
func perlTexts(ws []string) ([]string, bool) {
	r := perlReader{s: strings.Join(ws, " "), ok: true}
	r.read(0)
	return r.texts, r.ok
}

type perlReader struct {
	s     string
	i     int
	texts []string
	ok    bool
}

// perlRunCalls are the perl functions whose arguments are a command a
// shell or the system runs.
var perlRunCalls = map[string]bool{"system": true, "exec": true, "readpipe": true}

func perlIdent(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// read scans the code from the current byte to the end.
func (r *perlReader) read(depth int) {
	if depth > 4 {
		r.ok = false
		return
	}
	s := r.s
	for r.i < len(s) {
		c := s[r.i]
		switch {
		case c == shellUnresolvedMark:
			r.ok = false
			r.i++
		case c == '#' && (r.i == 0 || s[r.i-1] == ' ' || s[r.i-1] == '\t' || s[r.i-1] == '\n' || s[r.i-1] == ';'):
			for r.i < len(s) && s[r.i] != '\n' {
				r.i++
			}
		case c == '$' || c == '@' || c == '%' || c == '&':
			// A sigil before punctuation is a special variable ($', $", @_).
			r.i++
			if r.i < len(s) && !perlIdent(s[r.i]) && s[r.i] != '{' && s[r.i] != '$' {
				r.i++
			} else {
				for r.i < len(s) && (perlIdent(s[r.i]) || s[r.i] == ':') {
					r.i++
				}
			}
		case c == '\'' || c == '"':
			if _, _, ok := r.str(); !ok {
				r.ok = false
				return
			}
		case c == '`':
			r.i++
			cmd, lit, ok := r.until('`', 0, true)
			if !ok {
				r.ok = false
				return
			}
			r.add(cmd, lit)
		case perlIdent(c) && (c < '0' || c > '9'):
			start := r.i
			for r.i < len(s) && (perlIdent(s[r.i]) || s[r.i] == ':' && r.i+1 < len(s) && s[r.i+1] == ':') {
				if s[r.i] == ':' {
					r.i++
				}
				r.i++
			}
			r.word(s[start:r.i], depth)
			if !r.ok && r.i >= len(s) {
				return
			}
		default:
			r.i++
		}
	}
}

// word handles the identifier w that ends at the current byte.
func (r *perlReader) word(w string, depth int) {
	w = strings.TrimPrefix(strings.TrimPrefix(w, "CORE::GLOBAL::"), "CORE::")
	switch {
	case w == "q" || w == "qq" || w == "qw" || w == "m" || w == "qr" || w == "qx":
		if d, ok := r.quoteOpen(); ok {
			body, lit, closed := r.until(perlClose(d), d, w != "q" && w != "qw")
			if !closed {
				r.ok = false
				r.i = len(r.s)
				return
			}
			if w == "qx" {
				r.add(body, lit || d == '\'')
			}
			if w == "m" || w == "qr" {
				r.flags()
			}
		}
	case w == "s" || w == "y" || w == "tr":
		if d, ok := r.quoteOpen(); ok {
			if _, _, closed := r.until(perlClose(d), d, false); !closed {
				r.ok = false
				r.i = len(r.s)
				return
			}
			if perlClose(d) != d {
				r.space()
				if r.i >= len(r.s) {
					r.ok = false
					return
				}
				d = r.s[r.i]
				r.i++
			}
			repl, _, closed := r.until(perlClose(d), d, false)
			if !closed {
				r.ok = false
				r.i = len(r.s)
				return
			}
			start := r.i
			r.flags()
			if w == "s" {
				r.replacement(repl, strings.Count(r.s[start:r.i], "e"), depth)
			}
		}
	case perlRunCalls[w]:
		r.run()
	case w == "open" || w == "sysopen":
		r.open()
	case w == "eval" || w == "evalbytes":
		r.eval(depth)
	}
}

// replacement reads the replacement repl of a substitution with evals e
// flags. With /e the replacement is perl code, read as code; with /ee the
// value of that code is run again as code, which the reader follows only
// when the code is one literal string (s/x/'system(...)'/ee). y/// and
// tr/// have no /e: their second part is never code.
func (r *perlReader) replacement(repl string, e, depth int) {
	if e == 0 {
		return
	}
	code := perlReader{s: repl, ok: true}
	code.read(depth + 1)
	r.texts = append(r.texts, code.texts...)
	r.ok = r.ok && code.ok
	if e == 1 {
		return
	}
	lit := perlReader{s: repl, ok: true}
	text, ok := lit.lit()
	lit.space()
	if e > 2 || !ok || lit.i < len(repl) {
		r.ok = false
		return
	}
	again := perlReader{s: text, ok: true}
	again.read(depth + 2)
	r.texts = append(r.texts, again.texts...)
	r.ok = r.ok && again.ok
}

// space skips white space.
func (r *perlReader) space() {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\t' || r.s[r.i] == '\n') {
		r.i++
	}
}

// flags skips the modifier letters after a match or substitution.
func (r *perlReader) flags() {
	for r.i < len(r.s) && perlIdent(r.s[r.i]) {
		r.i++
	}
}

// quoteOpen reads the opening delimiter of a quote-like operator after its
// name, and false when the name is not one (a hash key, q => 1).
func (r *perlReader) quoteOpen() (byte, bool) {
	j := r.i
	for j < len(r.s) && (r.s[j] == ' ' || r.s[j] == '\t') {
		j++
	}
	if j >= len(r.s) {
		return 0, false
	}
	d := r.s[j]
	if perlIdent(d) || d == ',' || d == ';' || d == ')' || d == '=' && j+1 < len(r.s) && r.s[j+1] == '>' ||
		d == '}' || d == shellUnresolvedMark || j > r.i && d == '#' {
		return 0, false
	}
	r.i = j + 1
	return d, true
}

func perlClose(d byte) byte {
	switch d {
	case '(':
		return ')'
	case '[':
		return ']'
	case '{':
		return '}'
	case '<':
		return '>'
	}
	return d
}

// until reads up to the closing delimiter end (nesting open when it
// differs), unescaping backslashes. lit is false when interp is set and the
// text interpolates a variable; closed is false at the end of the code.
func (r *perlReader) until(end, open byte, interp bool) (string, bool, bool) {
	var b strings.Builder
	lit, nest := true, 0
	for r.i < len(r.s) {
		c := r.s[r.i]
		r.i++
		switch {
		case c == '\\' && r.i < len(r.s):
			e := r.s[r.i]
			r.i++
			switch {
			case !interp && e != end && e != open && e != '\\':
				b.WriteByte('\\')
				b.WriteByte(e)
			case interp && e == 'n':
				b.WriteByte('\n')
			case interp && e == 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(e)
			}
		case c == open && open != end:
			nest++
			b.WriteByte(c)
		case c == end && nest > 0:
			nest--
			b.WriteByte(c)
		case c == end:
			return b.String(), lit, true
		default:
			if interp && (c == '$' || c == '@') && r.i < len(r.s) && r.s[r.i] != end && r.s[r.i] != ' ' {
				lit = false
			}
			b.WriteByte(c)
		}
	}
	return b.String(), lit, false
}

// str reads a quoted string at the current byte: its text, whether it is
// literal, and false when it does not close.
func (r *perlReader) str() (string, bool, bool) {
	q := r.s[r.i]
	r.i++
	return r.until(q, q, q == '"')
}

// lit reads a literal string argument at the current byte: a quoted string
// or q(...)/qq(...). ok is false when the argument is something else or
// interpolates.
func (r *perlReader) lit() (string, bool) {
	r.space()
	if r.i >= len(r.s) {
		return "", false
	}
	switch c := r.s[r.i]; {
	case c == '\'' || c == '"':
		t, lit, closed := r.str()
		return t, lit && closed
	case c == 'q' && r.i+1 < len(r.s):
		j := r.i + 1
		interp := false
		if r.s[j] == 'q' {
			j++
			interp = true
		}
		save := r.i
		r.i = j
		if d, ok := r.quoteOpen(); ok {
			t, lit, closed := r.until(perlClose(d), d, interp)
			return t, lit && closed
		}
		r.i = save
	}
	return "", false
}

// args reads the literal arguments of a call: optional parentheses, then
// strings separated by commas. ok is false when an argument is not a
// literal string.
func (r *perlReader) args() ([]string, bool) {
	r.space()
	paren := r.i < len(r.s) && r.s[r.i] == '('
	if paren {
		r.i++
	}
	var out []string
	for {
		t, ok := r.lit()
		if !ok {
			return out, false
		}
		out = append(out, t)
		r.space()
		if r.i < len(r.s) && r.s[r.i] == ',' {
			r.i++
			continue
		}
		if paren {
			if r.i >= len(r.s) || r.s[r.i] != ')' {
				return out, false
			}
			r.i++
			return out, true
		}
		// A string joined to more text ("a" . $b, "a" x 2) is not the
		// literal alone.
		if r.i < len(r.s) && (r.s[r.i] == '.' || r.s[r.i] == 'x' && r.i+1 < len(r.s) && !perlIdent(r.s[r.i+1])) {
			return out, false
		}
		return out, true
	}
}

// add records the command text cmd; a text that is not literal makes the
// read incomplete.
func (r *perlReader) add(cmd string, lit bool) {
	if !lit {
		r.ok = false
		return
	}
	r.texts = append(r.texts, cmd)
}

// command records the command of system LIST or exec LIST: one string is
// a shell text, more are the words of a program call.
func (r *perlReader) command(args []string) {
	if len(args) == 1 {
		r.texts = append(r.texts, args[0])
		return
	}
	q := make([]string, len(args))
	for n, a := range args {
		q[n] = shellQuoteWord(a)
	}
	r.texts = append(r.texts, strings.Join(q, " "))
}

// run reads the arguments of system, exec or readpipe.
func (r *perlReader) run() {
	save := r.i
	r.space()
	if r.i < len(r.s) && r.s[r.i] == '=' && r.i+1 < len(r.s) && r.s[r.i+1] == '>' {
		return // a hash key: system => 1
	}
	r.i = save
	args, ok := r.args()
	if !ok || len(args) == 0 {
		r.ok = false
		r.i = save
		return
	}
	r.command(args)
}

// open reads open FH, MODE, LIST and open FH, EXPR: a pipe mode runs the
// command that follows, a two-argument form runs the text before or after
// its pipe sign.
func (r *perlReader) open() {
	save := r.i
	r.space()
	paren := r.i < len(r.s) && r.s[r.i] == '('
	if paren {
		r.i++
	}
	// The handle: a bareword, my $fh, $fh or a glob.
	r.space()
	if strings.HasPrefix(r.s[r.i:], "my ") || strings.HasPrefix(r.s[r.i:], "our ") || strings.HasPrefix(r.s[r.i:], "local ") {
		r.i = strings.IndexByte(r.s[r.i:], ' ') + r.i + 1
		r.space()
	}
	for r.i < len(r.s) && (perlIdent(r.s[r.i]) || r.s[r.i] == '$' || r.s[r.i] == '*' || r.s[r.i] == ':') {
		r.i++
	}
	r.space()
	if r.i >= len(r.s) || r.s[r.i] != ',' {
		r.ok = false
		r.i = save
		return
	}
	r.i++
	args, ok := r.args()
	if len(args) == 0 {
		r.ok = false
		r.i = save
		return
	}
	mode := strings.TrimSpace(args[0])
	switch {
	case len(args) == 1 && !ok:
		r.ok = false
	case mode == "-|" || mode == "|-":
		if len(args) < 2 || !ok {
			r.ok = false
			return
		}
		r.command(args[1:])
	case len(args) == 1 && strings.HasPrefix(mode, "|"):
		r.texts = append(r.texts, strings.TrimSpace(mode[1:]))
	case len(args) == 1 && strings.HasSuffix(mode, "|"):
		r.texts = append(r.texts, strings.TrimSpace(strings.TrimSuffix(mode, "|")))
	case strings.Contains(mode, "|"):
		r.ok = false
	}
}

// eval reads eval STRING: the code of a literal string is read again; any
// other string is code the reader cannot read. eval BLOCK is code in
// place.
func (r *perlReader) eval(depth int) {
	save := r.i
	r.space()
	if r.i >= len(r.s) || r.s[r.i] == '{' || r.s[r.i] == ';' || r.s[r.i] == '}' {
		r.i = save
		return
	}
	args, ok := r.args()
	if !ok || len(args) != 1 {
		r.ok = false
		r.i = save
		return
	}
	inner := perlReader{s: args[0], ok: true}
	inner.read(depth + 1)
	r.texts = append(r.texts, inner.texts...)
	r.ok = r.ok && inner.ok
}
