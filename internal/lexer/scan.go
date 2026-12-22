package lexer

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// The rules in this file follow the lexers of the servers: scan.l in
// PostgreSQL 13 and 17, sql/sql_lex.cc in MySQL and MariaDB, tokenize.c in
// SQLite, and the grammar of Microsoft's ScriptDom for T-SQL. A character that
// the guard and the server read differently can hide a statement, so a rule
// changes here only with the server's source at hand.

// NumberRule selects where a numeric literal ends. No server needs a space
// after it: `SELECT 1e0INTO n` is a number and INTO.
type NumberRule uint8

const (
	// NumbersANSI: the exponent needs a digit (PostgreSQL, SQLite).
	NumbersANSI NumberRule = iota
	// NumbersMySQL: like NumbersANSI, but a word may start with digits, so
	// that `1a` is a name.
	NumbersMySQL
	// NumbersTSQL: the exponent needs no digit (`1e`), and neither does a
	// binary constant (`0x`).
	NumbersTSQL
)

type elemKind uint8

const (
	elemSpace elemKind = iota
	elemComment
	elemMarker // opener or closer of an executable comment
	elemString
	elemQuoted // quoted identifier, or MySQL "..."
	elemNumber
	elemWord
	elemSymbol
)

// element is one lexical element of the input. For elemString and elemQuoted,
// from and to delimit the text between the quotes.
type element struct {
	kind      elemKind
	end       int
	from, to  int
	quote     byte
	backslash bool
	escaped   bool // the text holds an escape
	unicode   bool // U&"..."
	split     bool // goes on in the next line for the server, but not for psql
}

// name returns the text between the quotes without its escapes.
func (el element) name(s string) string {
	text := s[el.from:el.to]
	if !el.escaped {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); i++ {
		if i+1 < len(text) && (text[i] == el.quote || el.backslash && text[i] == '\\') {
			i++
		}
		b.WriteByte(text[i])
	}
	return b.String()
}

type scanner struct {
	s         string
	opts      *Options
	execDepth int // open executable comments
}

// next returns the element that starts at s[i].
func (sc *scanner) next(i int) (element, error) {
	s, opts := sc.s, sc.opts
	c := s[i]

	if end := sc.spaceEnd(i); end > i {
		return element{kind: elemSpace, end: end}, nil
	}

	switch {
	case c == '-' && strings.HasPrefix(s[i:], "--") &&
		(!opts.MySQLDashComment || i+2 == len(s) || isMySQLCommentSpace(s[i+2])),
		c == '#' && opts.HashLineComments:
		return element{kind: elemComment, end: sc.lineEnd(i)}, nil

	case c == '/' && strings.HasPrefix(s[i:], "/*"):
		if opts.MySQLExecComments {
			if n := mysqlExecCommentOpenerLen(s, i); n > 0 {
				sc.execDepth++
				return element{kind: elemMarker, end: i + n}, nil
			}
		}
		end, ok := blockCommentEnd(s, i, opts.NestedBlockComments)
		if !ok {
			return element{}, errUnclosedComment
		}
		return element{kind: elemComment, end: end}, nil

	case c == '*' && sc.execDepth > 0 && strings.HasPrefix(s[i:], "*/"):
		sc.execDepth--
		return element{kind: elemMarker, end: i + 2}, nil

	case c == '\'':
		return delimited(s, i+1, '\'', elemString, opts.BackslashStrings, "string literal")

	case (c == 'E' || c == 'e') && opts.EscapeStrings && strings.HasPrefix(s[i+1:], "'"):
		return sc.escapeString(i)

	case (c == 'U' || c == 'u') && opts.UnicodeIdentifiers && strings.HasPrefix(s[i+1:], `&"`):
		el, err := delimited(s, i+3, '"', elemQuoted, false, "double-quoted identifier")
		el.unicode = true
		return el, err

	case c == '$' && opts.DollarQuotes:
		if tag, body, ok := scanDollarTag(s, i); ok {
			n := strings.Index(s[body:], tag)
			if n < 0 {
				return element{}, UnclosedError("dollar-quoted string " + tag)
			}
			return element{kind: elemString, end: body + n + len(tag), from: body, to: body + n}, nil
		}

	case c == '`' && opts.BacktickIdentifiers:
		return delimited(s, i+1, '`', elemQuoted, false, "backtick identifier")

	case c == '[' && opts.BracketIdentifiers:
		if !opts.BracketEscapeDoubled {
			n := strings.IndexByte(s[i:], ']')
			if n < 0 {
				return element{}, UnclosedError("bracket identifier")
			}
			return element{kind: elemQuoted, end: i + n + 1, from: i + 1, to: i + n}, nil
		}
		return delimited(s, i+1, ']', elemQuoted, false, "bracket identifier")

	case c == '"' && opts.DoubleQuoteBackslash:
		return delimited(s, i+1, '"', elemQuoted, true, "double-quoted literal")

	case c == '"' && opts.DoubleQuoteIdentifiers:
		return delimited(s, i+1, '"', elemQuoted, false, "double-quoted identifier")
	}

	if opts.SQLiteVariables && strings.IndexByte("$@:#", c) >= 0 {
		return element{kind: elemSymbol, end: sqliteVariableEnd(s, i)}, nil
	}
	if end, ok := sc.numberEnd(i); ok {
		return element{kind: elemNumber, end: end}, nil
	}
	if end := sc.wordEnd(i); end > i {
		return element{kind: elemWord, end: end}, nil
	}
	size := 1
	if c >= utf8.RuneSelf {
		_, size = utf8.DecodeRuneInString(s[i:])
	}
	return element{kind: elemSymbol, end: i + size}, nil
}

// spaceEnd returns the end of the whitespace at s[i], or i without any.
func (sc *scanner) spaceEnd(i int) int {
	s := sc.s
	for i < len(s) {
		switch {
		case isSpace(s[i]):
			i++
		case sc.opts.UnicodeSpaces && s[i] < ' ':
			i++
		case sc.opts.UnicodeSpaces && s[i] >= utf8.RuneSelf:
			r, size := utf8.DecodeRuneInString(s[i:])
			if !isTSQLSpace(r) {
				return i
			}
			i += size
		case sc.opts.ByteOrderMark && strings.HasPrefix(s[i:], "\ufeff"):
			i += len("\ufeff")
		default:
			return i
		}
	}
	return i
}

// lineEnd returns the end of the line comment at s[i], without the line ending.
func (sc *scanner) lineEnd(i int) int {
	ending := "\n"
	if sc.opts.CarriageReturnEndsLine {
		ending = "\r\n"
	}
	if n := strings.IndexAny(sc.s[i:], ending); n >= 0 {
		return i + n
	}
	return len(sc.s)
}

// blockCommentEnd returns the index after the comment that starts at s[i].
func blockCommentEnd(s string, i int, nested bool) (int, bool) {
	depth := 0
	for i+1 < len(s) {
		switch {
		case s[i] == '/' && s[i+1] == '*' && (nested || depth == 0):
			depth++
			i += 2
		case s[i] == '*' && s[i+1] == '/':
			depth--
			i += 2
			if depth == 0 {
				return i, true
			}
		default:
			i++
		}
	}
	return 0, false
}

// delimited scans up to the closing quote of a string or an identifier whose
// text starts at s[from]. A doubled quote is an escape, and so is a backslash
// when backslash is set. name goes into the error for a missing quote.
func delimited(s string, from int, quote byte, kind elemKind, backslash bool, name string) (element, error) {
	el := element{kind: kind, from: from, quote: quote, backslash: backslash}
	for i := from; i < len(s); i++ {
		switch {
		case backslash && s[i] == '\\':
			el.escaped = true
			i++
		case s[i] != quote:
		case i+1 < len(s) && s[i+1] == quote:
			el.escaped = true
			i++
		default:
			el.to, el.end = i, i+1
			return el, nil
		}
	}
	return element{}, UnclosedError(name)
}

// escapeString scans the PostgreSQL string E'...' at s[i]. A second quoted part
// after a line break belongs to the string and keeps its backslash escapes. psql
// reads each line alone and takes that part for a string without such escapes.
func (sc *scanner) escapeString(i int) (element, error) {
	el, err := delimited(sc.s, i+2, '\'', elemString, true, "escape string literal")
	for err == nil {
		next := sc.continuation(el.end)
		if next < 0 {
			break
		}
		if sc.opts.stopAtCommand && strings.Contains(sc.s[el.end:next], "\n") {
			el.split = true
			break
		}
		var part element
		part, err = delimited(sc.s, next+1, '\'', elemString, true, "escape string literal")
		el.end = part.end
	}
	return el, err
}

// continuation returns the index of the quote that continues the string ending
// at s[i], or -1. Between the two parts there are only spaces and line
// comments, with at least one line break.
func (sc *scanner) continuation(i int) int {
	s, lineBreak := sc.s, false
	for i < len(s) {
		switch {
		case s[i] == '\n' || s[i] == '\r':
			lineBreak = true
			i++
		case isSpace(s[i]):
			i++
		case strings.HasPrefix(s[i:], "--"):
			i = sc.lineEnd(i)
		case s[i] == '\'' && lineBreak:
			return i
		default:
			return -1
		}
	}
	return -1
}

// numberEnd returns the end of the numeric literal at s[i], if there is one.
func (sc *scanner) numberEnd(i int) (int, bool) {
	s := sc.s
	dot := s[i] == '.' && i+1 < len(s) && isDigit(s[i+1])
	if !dot && !isDigit(s[i]) {
		return 0, false
	}
	switch sc.opts.Numbers {
	case NumbersMySQL:
		if dot && i > 0 && sc.isWordByte(s[i-1]) {
			return 0, false // the dot in `db.1table`
		}
		if !dot && sc.isMySQLName(i) {
			return 0, false
		}
	case NumbersTSQL:
		if s[i] == '0' && i+1 < len(s) && s[i+1]|0x20 == 'x' {
			i += 2
			for i < len(s) && isHexDigit(s[i]) {
				i++
			}
			return i, true
		}
	}
	i = digitsEnd(s, i)
	if i < len(s) && s[i] == '.' && !strings.HasPrefix(s[i:], "..") {
		i = digitsEnd(s, i+1)
	}
	if i < len(s) && s[i]|0x20 == 'e' {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if sc.opts.Numbers == NumbersTSQL || j < len(s) && isDigit(s[j]) {
			i = digitsEnd(s, j)
		}
	}
	return i, true
}

// isMySQLName reports whether the digit at s[i] starts a name: a word follows
// the digits, or the name is the part after the dot in `db.1table`.
func (sc *scanner) isMySQLName(i int) bool {
	s := sc.s
	if i > 1 && s[i-1] == '.' && sc.isWordByte(s[i-2]) {
		return true
	}
	end := i
	for end < len(s) && isDigit(s[end]) {
		end++
	}
	if end == len(s) || !sc.isWordByte(s[end]) {
		return false
	}
	if end == i+1 && s[i] == '0' && (s[end] == 'x' || s[end] == 'b') {
		return true // 0x41 and 0b01 have the extent of a word
	}
	if s[end]|0x20 != 'e' {
		return true
	}
	end++
	if end < len(s) && (s[end] == '+' || s[end] == '-') {
		end++
	}
	return end == len(s) || !isDigit(s[end])
}

// digitsEnd returns the end of the digits at s[i]. PostgreSQL 16 and SQLite
// accept `_` between two digits.
func digitsEnd(s string, i int) int {
	for i < len(s) && (isDigit(s[i]) || s[i] == '_' && isDigit(s[i-1]) && i+1 < len(s) && isDigit(s[i+1])) {
		i++
	}
	return i
}

// wordEnd returns the end of the keyword or the name at s[i], or i without any.
func (sc *scanner) wordEnd(i int) int {
	s, start := sc.s, i
	for i < len(s) {
		c := s[i]
		if c >= utf8.RuneSelf && sc.opts.UnicodeSpaces {
			r, size := utf8.DecodeRuneInString(s[i:])
			if isTSQLSpace(r) || i == start && isTSQLMoneySign(r) {
				return i
			}
			i += size
			continue
		}
		if i == start && isDigit(c) && sc.opts.Numbers != NumbersMySQL {
			return i
		}
		if !sc.isWordByte(c) && !(i == start && strings.IndexByte(sc.opts.WordStart, c) >= 0) {
			return i
		}
		if i == start && c == '$' && strings.IndexByte(sc.opts.WordStart, c) < 0 {
			return i
		}
		i++
	}
	return i
}

// isWordByte reports whether c can continue a word.
func (sc *scanner) isWordByte(c byte) bool {
	return isAlpha(c) || isDigit(c) || c == '_' || c >= utf8.RuneSelf ||
		strings.IndexByte(sc.opts.WordInner, c) >= 0
}

// sqliteVariableEnd returns the end of the SQLite variable at s[i]. Its name
// can hold `::` and end with a suffix in parentheses, `$a::b(c)`, in which
// quotes and semicolons mean nothing.
func sqliteVariableEnd(s string, i int) int {
	named := false
	for i++; i < len(s); i++ {
		c := s[i]
		switch {
		case isAlpha(c) || isDigit(c) || c == '_' || c == '$' || c >= utf8.RuneSelf:
			named = true
		case c == '(' && named:
			for i++; i < len(s) && !isSpace(s[i]) && s[i] != ')'; i++ {
			}
			if i < len(s) && s[i] == ')' {
				i++
			}
			return i
		case c == ':' && strings.HasPrefix(s[i:], "::"):
			i++
		default:
			return i
		}
	}
	return i
}

// scanDollarTag checks whether s[i:] starts a valid PostgreSQL dollar-quote
// tag ($tag$ or $$). Per PG grammar, non-empty tags must start with
// [A-Za-z_] (or non-ASCII >= 0x80) and continue with [A-Za-z0-9_] (or >= 0x80).
// No dots, '@', '#', or leading digits ($1 is a positional parameter).
func scanDollarTag(s string, i int) (tag string, end int, ok bool) {
	j := i + 1
	for j < len(s) && (isAlpha(s[j]) || s[j] == '_' || s[j] >= utf8.RuneSelf || j > i+1 && isDigit(s[j])) {
		j++
	}
	if j == len(s) || s[j] != '$' {
		return "", 0, false
	}
	return s[i : j+1], j + 1, true
}

func mysqlExecCommentOpenerLen(s string, i int) int {
	marker := 0
	switch {
	case strings.HasPrefix(s[i:], "/*!"):
		marker = 3
	case strings.HasPrefix(s[i:], "/*M!"): // MariaDB
		marker = 4
	default:
		return 0
	}
	for i+marker < len(s) && isDigit(s[i+marker]) {
		marker++
	}
	return marker
}

// decodeUnicodeNames replaces the escapes in the names written as U&"..." with
// the characters they stand for. The escape character is a backslash unless
// UESCAPE '!' after the name sets another one; the result leaves that clause
// out. PostgreSQL rejects a name with a bad escape; such a name stays as written.
func decodeUnicodeNames(tokens []Token) []Token {
	out := tokens[:0]
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t.unicode {
			escape := byte('\\')
			if i+2 < len(tokens) && tokens[i+1].IsKeyword("UESCAPE") &&
				tokens[i+2].Kind == TokString && len(tokens[i+2].Val) == 1 {
				escape = tokens[i+2].Val[0]
				i += 2
			}
			if name, ok := decodeUnicodeName(t.Val, escape); ok {
				t.Val = name
			}
		}
		out = append(out, t)
	}
	return out
}

func decodeUnicodeName(name string, escape byte) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(name); {
		if name[i] != escape {
			b.WriteByte(name[i])
			i++
			continue
		}
		i++
		digits := 4
		switch {
		case i < len(name) && name[i] == escape:
			b.WriteByte(escape)
			i++
			continue
		case i < len(name) && name[i] == '+':
			digits = 6
			i++
		}
		if i+digits > len(name) {
			return "", false
		}
		r, err := strconv.ParseUint(name[i:i+digits], 16, 32)
		if err != nil {
			return "", false
		}
		b.WriteRune(rune(r)) // at most six hexadecimal digits
		i += digits
	}
	return b.String(), true
}

// blankBytes overwrites b with spaces and keeps the line breaks.
func blankBytes(b []byte) {
	for i := range b {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
}

// upperASCII is the keyword form of a word. No server folds other letters:
// strings.ToUpper would make SELECT out of `ſELECT`.
func upperASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			continue
		}
		b := []byte(s)
		for ; i < len(b); i++ {
			if b[i] >= 'a' && b[i] <= 'z' {
				b[i] -= 'a' - 'A'
			}
		}
		return string(b)
	}
	return s
}

// lowerASCII is the form of a name on a server that ignores its case.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func isSpace(b byte) bool {
	return b == ' ' || b >= '\t' && b <= '\r'
}

// isTSQLSpace reports whether SQL Server reads r, a character outside ASCII, as
// whitespace.
func isTSQLSpace(r rune) bool {
	switch r {
	case 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200b
}

// isTSQLMoneySign reports whether r starts a money constant. `£1INTO` is a
// constant and INTO.
func isTSQLMoneySign(r rune) bool {
	switch r {
	case 0xa3, 0xa4, 0xa5, 0x9f2, 0x9f3, 0xe3f, 0x20ac:
		return true
	}
	return r >= 0x20a1 && r <= 0x20ab && r != 0x20a5
}

// isMySQLCommentSpace reports whether b after "--" starts a line comment:
// whitespace or any other control character.
func isMySQLCommentSpace(b byte) bool {
	return b <= ' ' || b == 0x7f
}

func isAlpha(b byte) bool {
	return b|0x20 >= 'a' && b|0x20 <= 'z'
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isHexDigit(b byte) bool {
	return isDigit(b) || b|0x20 >= 'a' && b|0x20 <= 'f'
}
