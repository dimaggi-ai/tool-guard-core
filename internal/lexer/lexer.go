// Package lexer implements a dialect-aware, token-preserving SQL lexer
// and structural analyzer shared by the classifiers under pkg/sqlguard and by
// pkg/engine.
//
// Design invariant: quoted identifiers ("ident", `ident`, [ident]) are
// NEVER erased to spaces. They are unquoted and emitted as identifier
// tokens so function, table, CTE, and keyword-resolution passes see the
// exact identifier names the database engine will execute. Comments and
// string literals are stripped according to dialect-specific escape and
// comment rules, and any unclosed construct returns an UnclosedError so
// callers fail closed.
package lexer

import (
	"sort"
	"strings"
)

// Options configures dialect-specific lexical rules.
type Options struct {
	// DollarQuotes enables PostgreSQL $tag$...$tag$ string literals.
	DollarQuotes bool
	// RoutineBodies reads $tag$...$tag$ as a string only where the body of a
	// PostgreSQL routine can stand, in CREATE FUNCTION and DO. It is for a text
	// whose server is not known, and only pkg/engine sets it.
	RoutineBodies bool
	// EscapeStrings enables PostgreSQL E'...' / e'...' escape strings
	// where \' and \\ are backslash escapes (in addition to '').
	EscapeStrings bool
	// BackslashStrings enables backslash escapes (\', \\) inside '...'
	// string literals (MySQL default sql_mode).
	BackslashStrings bool
	// BacktickIdentifiers enables MySQL `ident` quoting (doubled `` escape).
	BacktickIdentifiers bool
	// BracketIdentifiers enables MSSQL/SQLite [ident] quoting.
	BracketIdentifiers bool
	// BracketEscapeDoubled enables MSSQL doubled ]] escape inside [...].
	BracketEscapeDoubled bool
	// DoubleQuoteIdentifiers enables ANSI "ident" quoting (doubled "" escape).
	DoubleQuoteIdentifiers bool
	// DoubleQuoteBackslash enables MySQL default "..." string/literal mode
	// with \" and \\ backslash escapes (in addition to "").
	DoubleQuoteBackslash bool
	// NestedBlockComments enables nested /* /* */ */ block comments
	// (PostgreSQL and MSSQL). When false (MySQL, SQLite), the first */
	// closes the comment.
	NestedBlockComments bool
	// MySQLExecComments unwraps every MySQL/MariaDB executable comment
	// (/*!...*/, /*!50000 ...*/, /*M!...*/) so its inner SQL is lexed as
	// live tokens. That is one reading of the input: a server skips a
	// comment for a newer version. MySQLServers gives all of them.
	MySQLExecComments bool
	// MySQLDashComment requires whitespace/control or EOF after "--" to
	// start a line comment (MySQL rule; "--1" is double negation, not a comment).
	MySQLDashComment bool
	// HashLineComments treats "#" as starting a line comment to EOL (MySQL).
	HashLineComments bool
	// SplitGO treats standalone "GO" lines as T-SQL batch separators (MSSQL).
	SplitGO bool
	// CarriageReturnEndsLine makes "\r" end a line comment, like "\n"
	// (PostgreSQL, MSSQL). In MySQL and SQLite the comment goes on.
	CarriageReturnEndsLine bool
	// UnicodeSpaces makes control characters and the space characters outside
	// ASCII whitespace (MSSQL). Elsewhere U+00A0 is a letter.
	UnicodeSpaces bool
	// ByteOrderMark makes U+FEFF whitespace between two tokens (SQLite).
	ByteOrderMark bool
	// UnicodeIdentifiers enables PostgreSQL U&"..." identifiers.
	UnicodeIdentifiers bool
	// StringIdentifiers lets '...' stand for a name, as in FROM 'users'
	// (SQLite). Such a string becomes a TokDoubleQuoted.
	StringIdentifiers bool
	// SQLiteVariables enables the variables $a::b(c), @a, :a and #a.
	SQLiteVariables bool
	// WordStart and WordInner hold the characters that can start and continue
	// a word, besides letters, digits, "_" and everything outside ASCII.
	WordStart, WordInner string
	// ClientCommands reads \g and the other backslash commands of psql, or of
	// mysql with HashLineComments. The server never sees them. A command that
	// sends or drops the text before it ends the statement like a semicolon.
	ClientCommands bool
	// WholeLineCommands makes the arguments of a psql command take the rest of
	// the line. Most commands end at a double backslash instead.
	WholeLineCommands bool
	// Numbers selects where a numeric literal ends.
	Numbers NumberRule
}

// Dialect presets.
var (
	PostgresOptions = Options{
		DollarQuotes:           true,
		EscapeStrings:          true,
		DoubleQuoteIdentifiers: true,
		NestedBlockComments:    true,
		CarriageReturnEndsLine: true,
		UnicodeIdentifiers:     true,
		WordInner:              "$",
	}

	MySQLOptions = Options{
		BackslashStrings:     true,
		BacktickIdentifiers:  true,
		DoubleQuoteBackslash: true,
		MySQLExecComments:    true,
		MySQLDashComment:     true,
		HashLineComments:     true,
		WordStart:            "$@",
		WordInner:            "$",
		Numbers:              NumbersMySQL,
	}

	// MySQLANSIOptions models MySQL with ANSI_QUOTES enabled so the
	// MySQL classifier can detect parser-differential attacks on \".
	MySQLANSIOptions = Options{
		BackslashStrings:       true,
		BacktickIdentifiers:    true,
		DoubleQuoteIdentifiers: true,
		MySQLExecComments:      true,
		MySQLDashComment:       true,
		HashLineComments:       true,
		WordStart:              "$@",
		WordInner:              "$",
		Numbers:                NumbersMySQL,
	}

	SQLiteOptions = Options{
		DoubleQuoteIdentifiers: true,
		BacktickIdentifiers:    true,
		BracketIdentifiers:     true,
		ByteOrderMark:          true,
		StringIdentifiers:      true,
		SQLiteVariables:        true,
		WordInner:              "$",
	}

	MSSQLOptions = Options{
		DoubleQuoteIdentifiers: true,
		BracketIdentifiers:     true,
		BracketEscapeDoubled:   true,
		NestedBlockComments:    true,
		SplitGO:                true,
		CarriageReturnEndsLine: true,
		UnicodeSpaces:          true,
		WordStart:              "@#",
		WordInner:              "@#$",
		Numbers:                NumbersTSQL,
	}

	// GenericOptions is used by standalone helper functions (CollectTables,
	// KeywordPastWith, etc.) operating on already-stripped text where quoted
	// identifiers from any dialect may appear.
	GenericOptions = Options{
		BacktickIdentifiers:    true,
		BracketIdentifiers:     true,
		BracketEscapeDoubled:   true,
		DoubleQuoteIdentifiers: true,
		NestedBlockComments:    true,
		WordStart:              "@#",
		WordInner:              "@#$",
		Numbers:                NumbersTSQL,
	}
)

// UnclosedError reports an unterminated comment, string literal, or
// quoted identifier that reached EOF before closing.
type UnclosedError string

func (e UnclosedError) Error() string {
	return "unclosed " + string(e) + " before EOF"
}

const (
	errUnclosedComment     = UnclosedError("block comment")
	errUnclosedExecComment = UnclosedError("executable comment")
)

// TokenKind classifies a lexed SQL token.
type TokenKind uint8

const (
	TokIdent        TokenKind = iota // unquoted identifier or SQL keyword
	TokQuotedIdent                   // "ident", `ident`, [ident]
	TokDoubleQuoted                  // MySQL "..." (may be string or ANSI ident)
	TokString                        // '...', E'...', $tag$...$tag$
	TokNumber                        // numeric literal
	TokLParen                        // (
	TokRParen                        // )
	TokComma                         // ,
	TokSemicolon                     // ;
	TokDot                           // .
	TokOther                         // other operator or symbol
	TokUnclosed                      // a quote without its end, from LexOpen or with ClientCommands
)

// Token represents a single lexed SQL token.
type Token struct {
	Kind  TokenKind
	Val   string // unquoted text for identifiers and strings; raw text for the rest
	Upper string // uppercase Val for unquoted TokIdent ONLY; empty for quoted/other
	Line  int    // 0-based line number

	pos     int  // offset of the first byte
	unicode bool // U&"..." whose Unicode escapes are not decoded yet
}

// IsKeyword reports whether t is an unquoted identifier matching upper-case kw.
func (t Token) IsKeyword(kw string) bool {
	return t.Kind == TokIdent && t.Upper == kw
}

// IsIdent reports whether t can serve as a SQL identifier (unquoted or quoted).
func (t Token) IsIdent() bool {
	return (t.Kind == TokIdent || t.Kind == TokQuotedIdent || t.Kind == TokDoubleQuoted) && t.Val != ""
}

// IsQuoted reports whether t came from a quoted identifier/literal construct.
func (t Token) IsQuoted() bool {
	return t.Kind == TokQuotedIdent || t.Kind == TokDoubleQuoted
}

// IdentLower returns the lower-cased identifier text.
func (t Token) IdentLower() string {
	return strings.ToLower(t.Val)
}

// Lex tokenizes SQL input in a single O(N) pass according to opts.
// Comments are discarded (except MySQL executable comments, which are
// unwrapped), string literals are collapsed to TokString, and quoted
// identifiers are unquoted into TokQuotedIdent / TokDoubleQuoted.
// Any unclosed comment, string, or quoted identifier returns an UnclosedError.
func Lex(s string, opts Options) ([]Token, error) {
	tokens, _, err := lex(s, opts)
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

// LexOpen is Lex for a caller that has to judge the statements before an
// unclosed construct, since a server can run them. An unclosed string or
// identifier becomes a TokUnclosed at the end, and an unclosed comment is a
// comment up to the end.
func LexOpen(s string, opts Options) []Token {
	tokens, _, err := lex(s, opts)
	if err != nil && err != errUnclosedComment && err != errUnclosedExecComment {
		tokens = append(tokens, Token{Kind: TokUnclosed})
	}
	return tokens
}

// CloseText returns a text that Lex accepts for one with an unclosed construct:
// an empty string literal stands for an unclosed string or identifier, and an
// unclosed comment is left out. An unclosed executable comment stays.
func CloseText(s string, opts Options) string {
	_, end, err := lex(s, opts)
	switch err {
	case nil, errUnclosedExecComment:
		return s
	case errUnclosedComment:
		return s[:end]
	}
	return s[:end] + "''"
}

// lex returns the tokens before an unclosed construct along with the offset of
// the construct and the error.
func lex(s string, opts Options) ([]Token, int, error) {
	tokens := make([]Token, 0, min(len(s)/4+8, 1024))
	unicodeNames := false
	line := 0
	stmt := 0     // index of the first token of the statement
	asked := -1   // the statement whose first AS $ was checked, so that a second one is not
	escaped := -1 // index of the last string in which a server with other rules sees an escaped quote
	sc := scanner{s: s, opts: &opts}
	var unclosed error
	i := 0
	for i < len(s) {
		if opts.RoutineBodies && s[i] == '$' && len(tokens) > stmt && asked != stmt {
			if tokens[len(tokens)-1].IsKeyword("AS") {
				asked = stmt
			}
			if tag, body, ok := scanDollarTag(s, i); ok && beforeRoutineBody(tokens[stmt:]) {
				n := strings.Index(s[body:], tag)
				if n >= 0 && !(opts.SplitGO && goLine.MatchString(s[body:body+n])) {
					tokens = append(tokens, Token{Kind: TokString, Val: s[body : body+n], Line: line, pos: i})
					end := body + n + len(tag)
					line += strings.Count(s[i:end], "\n")
					i = end
					continue
				}
			}
		}
		if opts.ClientCommands && s[i] == '\\' {
			if end, ends := clientCommand(s, i, &opts); end > i {
				switch {
				case ends:
					tokens = append(tokens, Token{Kind: TokSemicolon, Val: ";", Line: line, pos: i})
					stmt = len(tokens)
				case escaped >= stmt: // more likely an escape such as \n in a string of another server
					tokens = append(tokens, Token{Kind: TokUnclosed, Line: line, pos: i})
				}
				i = end
				continue
			}
		}
		el, err := sc.next(i)
		if err != nil {
			unclosed = err
			break
		}
		text := s[i:el.end]
		tok := Token{Line: line, pos: i}
		switch el.kind {
		case elemSpace, elemComment, elemMarker:
			line += strings.Count(text, "\n")
			i = el.end
			continue
		case elemString:
			tok.Kind = TokString
			if opts.StringIdentifiers {
				tok.Kind = TokDoubleQuoted
			}
			tok.Val = el.name(s)
		case elemQuoted:
			tok.Kind = TokQuotedIdent
			if opts.DoubleQuoteBackslash && text[0] == '"' {
				tok.Kind = TokDoubleQuoted
			}
			tok.Val = el.name(s)
			if el.unicode {
				tok.unicode = true
				unicodeNames = true
			}
		case elemNumber:
			tok.Kind, tok.Val = TokNumber, text
		case elemWord:
			tok.Kind, tok.Val, tok.Upper = TokIdent, text, upperASCII(text)
		case elemSymbol:
			tok.Kind, tok.Val = symbolKind(text), text
		}
		if opts.ClientCommands && (el.kind == elemString || el.kind == elemQuoted) && hasEscapedQuote(text, &opts) {
			escaped = len(tokens)
		}
		tokens = append(tokens, tok)
		if tok.Kind == TokSemicolon {
			stmt = len(tokens)
		}
		line += strings.Count(text, "\n")
		i = el.end
	}
	if unclosed == nil && sc.execDepth > 0 {
		unclosed = errUnclosedExecComment
	}
	if unicodeNames {
		tokens = decodeUnicodeNames(tokens)
	}
	return tokens, i, unclosed
}

// hasEscapedQuote reports whether the string ends elsewhere on a server with
// other rules for the backslash: 'don\' in PostgreSQL, 'C:\', b=' in MySQL.
func hasEscapedQuote(text string, opts *Options) bool {
	if opts.HashLineComments {
		return strings.Contains(text, `\'`) || strings.Contains(text, `\"`)
	}
	return text[0]|0x20 != 'e' && (strings.HasSuffix(text, `\'`) || strings.HasSuffix(text, `\"`))
}

// clientCommand returns the end of the client command at the backslash at i, or
// 0 when the client leaves the backslash in the SQL. ends reports that the text
// before the command is a statement of its own.
func clientCommand(s string, i int, opts *Options) (end int, ends bool) {
	if opts.HashLineComments {
		return mysqlCommand(s, i)
	}
	return psqlCommand(s, i, opts.WholeLineCommands)
}

// mysqlCommand reads one character after the backslash. \N is NULL.
func mysqlCommand(s string, i int) (end int, ends bool) {
	end = i + 2
	if end > len(s) {
		return 0, false
	}
	switch s[i+1] {
	case 'g', 'G', 'c': // \c drops the text before it
		if word := s[i+1 : wordEnd(s, i+1)]; len(word) > 1 && psqlEnds[word] {
			return 0, false // \gx and \gset are for psql
		}
		return end, true
	case '#', '?', 'e', 'h', 'n', 'p', 'q', 's', 't', 'W', 'w', 'x':
		return end, false
	case '!', '.', 'C', 'd', 'P', 'R', 'r', 'T', 'u': // with arguments
		for end < len(s) && s[end] != ';' && s[end] != '\n' {
			end++
		}
		return end, false
	}
	return 0, false
}

// psqlEnds lists the commands with which psql sends or drops the text before
// them. After any other command, also an unknown one, the statement goes on in
// the next line.
var psqlEnds = map[string]bool{
	"g": true, "gx": true, "gset": true, "gexec": true, "gdesc": true,
	"watch": true, "crosstabview": true, "sendpipeline": true,
	"r": true, "reset": true,
}

func wordEnd(s string, i int) int {
	for i < len(s) && (s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z') {
		i++
	}
	return i
}

func psqlCommand(s string, i int, wholeLine bool) (end int, ends bool) {
	end = i + 1
	if end < len(s) {
		switch s[end] {
		case ';': // a semicolon that does not send yet
			return end, false
		case ':':
			return 0, false
		}
	}
	for end < len(s) && s[end] != '\\' && !isSpace(s[end]) {
		end++
	}
	name := s[i+1 : end]
	ends = psqlEnds[name] && !(name == "r" && strings.HasPrefix(s[end:], `\n`)) // 'a\'b\r\n' in MySQL
	for ; end < len(s) && s[end] != '\n'; end++ {
		c := s[end]
		switch {
		case wholeLine:
		case c == '\\' && strings.HasPrefix(s[end+1:], `\`):
			return end + 2, ends
		case c == '\'' || c == '"' || c == '`':
			for end++; end < len(s) && s[end] != c; end++ {
				if s[end] == '\n' {
					return end, ends
				}
				if c == '\'' && s[end] == '\\' && end+1 < len(s) && s[end+1] != '\n' {
					end++
				}
			}
		}
	}
	return min(end, len(s)), ends
}

func symbolKind(text string) TokenKind {
	switch text {
	case "(":
		return TokLParen
	case ")":
		return TokRParen
	case ",":
		return TokComma
	case ";":
		return TokSemicolon
	case ".":
		return TokDot
	}
	return TokOther
}

// StripCommentsAndStrings erases comments and string literals to spaces
// (preserving newlines and byte length) while PRESERVING quoted identifiers
// intact (and failing closed with UnclosedError if any comment, string, or
// quoted identifier is unterminated). For MySQL executable comments, the
// opener (/*!50000) and closer (*/) are replaced with spaces so the inner
// SQL body remains visible.
func StripCommentsAndStrings(s string, opts Options) (string, error) {
	out := []byte(s)
	sc := scanner{s: s, opts: &opts}
	for i := 0; i < len(s); {
		el, err := sc.next(i)
		if err != nil {
			blankBytes(out[i:])
			return string(out), err
		}
		switch el.kind {
		case elemComment, elemMarker, elemString:
			blankBytes(out[i:el.end])
		}
		i = el.end
	}
	if sc.execDepth > 0 {
		return string(out), errUnclosedExecComment
	}
	return string(out), nil
}

// SplitStatements splits a lexed token slice into non-empty top-level
// statement slices on TokSemicolon (and standalone "GO" lines when splitGO).
func SplitStatements(tokens []Token, splitGO bool) [][]Token {
	var out [][]Token
	start := 0
	for i := 0; i < len(tokens); i++ {
		if tokens[i].Kind == TokSemicolon {
			if splitGO && betweenStrings(tokens, i) {
				continue
			}
			if i > start {
				out = append(out, tokens[start:i])
			}
			start = i + 1
			continue
		}
		if next := i + goTokens(tokens, i); splitGO && next > i {
			if i > start {
				out = append(out, tokens[start:i])
			}
			start, i = next, next-1
		}
	}
	if start < len(tokens) {
		out = append(out, tokens[start:])
	}
	return out
}

// SplitBatches returns the non-empty batches of a T-SQL text with a GO line, or
// nil when it has none. The client sends each batch on its own, so one that the
// server rejects does not stop the next one.
func SplitBatches(s string) []string {
	tokens := LexOpen(s, MSSQLOptions)
	var out []string
	found := false
	start, from := 0, 0 // the first token and the first byte of the batch
	for i := 0; i < len(tokens); i++ {
		n := goTokens(tokens, i)
		if n == 0 {
			continue
		}
		found = true
		if i > start {
			out = append(out, s[from:tokens[i].pos])
		}
		i += n - 1
		start, from = i+1, tokens[i].pos+len(tokens[i].Val)
	}
	if found && start < len(tokens) {
		out = append(out, s[from:])
	}
	return out
}

// SplitSQLiteLines splits a statement at the lines that hold only / or go. The
// sqlite3 shell before 3.55 ends a statement there.
func SplitSQLiteLines(stmt []Token) [][]Token {
	var out [][]Token
	start := 0
	for i := range stmt {
		if goTokens(stmt, i) != 1 && (!stmt[i].isOther("/") || !aloneOnLine(stmt, i, 1)) {
			continue
		}
		if i > start {
			out = append(out, stmt[start:i])
		}
		start = i + 1
	}
	if start < len(stmt) {
		out = append(out, stmt[start:])
	}
	return out
}

func (t Token) isOther(val string) bool { return t.Kind == TokOther && t.Val == val }

// aloneOnLine reports whether no other token stands on the line of the n tokens
// at index i.
func aloneOnLine(tokens []Token, i, n int) bool {
	onLine := func(j int) bool { return j >= 0 && j < len(tokens) && tokens[j].Line == tokens[i].Line }
	return !onLine(i-1) && !onLine(i+n)
}

// goTokens returns the number of tokens in the line at index i that separates
// two batches of T-SQL, GO or GO 5, or 0 when no such line starts there.
func goTokens(tokens []Token, i int) int {
	if !tokens[i].IsKeyword("GO") {
		return 0
	}
	n := 1
	if i+1 < len(tokens) && tokens[i+1].Line == tokens[i].Line && tokens[i+1].Kind == TokNumber { // GO 5 runs the batch five times
		n++
	}
	if !aloneOnLine(tokens, i, n) {
		return 0
	}
	return n
}

// betweenStrings reports whether the semicolon at i separates arguments, as in
// OPENROWSET('provider', 'server';'user';'password', t). No T-SQL statement
// starts with a string.
func betweenStrings(tokens []Token, i int) bool {
	if i == 0 || tokens[i-1].Kind != TokString {
		return false
	}
	i++
	if i < len(tokens) && tokens[i].IsKeyword("N") { // N'user'
		i++
	}
	return i < len(tokens) && tokens[i].Kind == TokString
}

// FirstKeyword returns the upper-cased keyword of the first token in stmt
// if it is an unquoted identifier, or "" otherwise.
func FirstKeyword(stmt []Token) string {
	if len(stmt) == 0 {
		return ""
	}
	if stmt[0].Kind == TokIdent {
		return stmt[0].Upper
	}
	return ""
}

// KeywordPastWith returns the upper-cased keyword that MainKeyword finds.
func KeywordPastWith(tokens []Token) (string, bool) {
	i, ok := MainKeyword(tokens)
	if !ok {
		return "", false
	}
	return tokens[i].Upper, true
}

// MainKeyword walks past a WITH [RECURSIVE] CTE list and returns the index of
// the keyword of the main statement following the CTEs. Returns (0, false) on
// any malformed, unbalanced, or ambiguous WITH clause so callers fail closed
// instead of defaulting to SELECT.
func MainKeyword(tokens []Token) (int, bool) {
	if len(tokens) == 0 || !tokens[0].IsKeyword("WITH") {
		return 0, false
	}
	i := 0
	// Allow bounded nested leading WITH clauses (e.g. WITH a AS (...) (WITH b AS (...) DELETE ...)).
	for depthGuard := 0; depthGuard < 32; depthGuard++ {
		if i >= len(tokens) || !tokens[i].IsKeyword("WITH") {
			break
		}
		i++
		if i < len(tokens) && tokens[i].IsKeyword("RECURSIVE") {
			i++
		}
		consumedCTE := false
		for i < len(tokens) {
			// CTE name: any identifier (quoted or unquoted), except unquoted AS.
			if !tokens[i].IsIdent() || tokens[i].IsKeyword("AS") {
				return 0, false
			}
			i++
			// Optional column list: (col1, col2, ...)
			if i < len(tokens) && tokens[i].Kind == TokLParen {
				next, ok := skipBalancedParens(tokens, i)
				if !ok {
					return 0, false
				}
				i = next
			}
			// Mandatory AS keyword.
			if i >= len(tokens) || !tokens[i].IsKeyword("AS") {
				return 0, false
			}
			i++
			// Optional [NOT] MATERIALIZED (Postgres / SQLite).
			if i < len(tokens) && tokens[i].IsKeyword("NOT") {
				i++
			}
			if i < len(tokens) && tokens[i].IsKeyword("MATERIALIZED") {
				i++
			}
			// Mandatory balanced ( ... ) CTE query body.
			if i >= len(tokens) || tokens[i].Kind != TokLParen {
				return 0, false
			}
			next, ok := skipBalancedParens(tokens, i)
			if !ok {
				return 0, false
			}
			i = next
			consumedCTE = true

			// Optional Postgres 14+ SEARCH ... SET <col> and CYCLE ... USING <col> clauses.
			i = skipCTESearchCycle(tokens, i)

			// Comma introduces another CTE; require that a CTE follows.
			if i < len(tokens) && tokens[i].Kind == TokComma {
				i++
				if i >= len(tokens) {
					return 0, false
				}
				continue
			}
			break
		}
		if !consumedCTE {
			return 0, false
		}
		// Peel leading "(" for parenthesized SELECT after WITH, e.g.
		// WITH x AS (SELECT 1) (SELECT * FROM x).
		for i < len(tokens) && tokens[i].Kind == TokLParen {
			i++
		}
		if i < len(tokens) && tokens[i].IsKeyword("WITH") {
			continue
		}
		if i < len(tokens) && tokens[i].Kind == TokIdent {
			return i, true
		}
		return 0, false
	}
	return 0, false
}

// HasModifyingCTE reports whether tokens contain any CTE definition
// (AS [[NOT] MATERIALIZED] (...)) that is a DELETE, UPDATE, INSERT, or MERGE.
// A CTE can have its own WITH clause in front of that word:
// WITH a AS (WITH b AS (SELECT 1) DELETE FROM t RETURNING i) SELECT * FROM a.
func HasModifyingCTE(tokens []Token) bool {
	closes := matchParens(tokens)
	depth := 0
	for i := 0; i < len(tokens); i++ {
		switch {
		case tokens[i].Kind == TokLParen:
			depth++
		case tokens[i].Kind == TokRParen:
			depth--
		}
		if !tokens[i].IsKeyword("AS") {
			continue
		}
		j := i + 1
		if j < len(tokens) && tokens[j].IsKeyword("NOT") {
			j++
		}
		if j < len(tokens) && tokens[j].IsKeyword("MATERIALIZED") {
			j++
		}
		if j >= len(tokens) || tokens[j].Kind != TokLParen {
			continue
		}
		if startsWrite(tokens, j+1) {
			return true
		}
		// Inside parentheses the word after the last CTE of a list belongs to
		// a query that is itself a CTE or a subquery.
		if depth > 0 && closes[j] >= 0 && startsWrite(tokens, skipCTESearchCycle(tokens, closes[j]+1)) {
			return true
		}
	}
	return false
}

// startsWrite reports whether the first word from index i on, after any "(",
// starts a write.
func startsWrite(tokens []Token, i int) bool {
	for i < len(tokens) && tokens[i].Kind == TokLParen {
		i++
	}
	if i < len(tokens) && tokens[i].Kind == TokIdent {
		switch tokens[i].Upper {
		case "DELETE", "UPDATE", "INSERT", "MERGE":
			return true
		}
	}
	return false
}

// CollectFunctions extracts all function-call names (ident followed by "(")
// from the statements, returning sorted, deduplicated unqualified and qualified
// lists. SQL keywords that precede "(" (IN, VALUES, EXISTS, etc.) and CTE
// definition names with column lists (WITH x(a) AS (...)) are excluded.
func CollectFunctions(stmts [][]Token) (unqualified []string, qualified []string) {
	unqualSet := make(map[string]struct{})
	qualSet := make(map[string]struct{})
	for _, stmt := range stmts {
		collectFunctions(stmt, unqualSet, qualSet)
	}
	return sortedKeys(unqualSet), sortedKeys(qualSet)
}

func collectFunctions(tokens []Token, unqualSet, qualSet map[string]struct{}) {
	closes := matchParens(tokens)
	cteNames := make(map[int]struct{})
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i].IsKeyword("WITH") {
			for _, def := range cteList(tokens, closes, i) {
				cteNames[def.name] = struct{}{}
			}
		}
		if tokens[i+1].Kind != TokLParen {
			continue
		}
		if !tokens[i].IsIdent() {
			continue
		}
		if _, isCTE := cteNames[i]; isCTE {
			continue
		}
		// Skip unquoted SQL keywords before "(", e.g. IN (...), VALUES (...).
		// Quoted identifiers like "in"(1) ARE function calls and are kept.
		if tokens[i].Kind == TokIdent && isSQLKeywordBeforeParen(tokens[i].IdentLower()) {
			continue
		}
		// Skip table/alias column lists: INSERT INTO t (a, b), ... AS t(c int).
		if i > 0 && (tokens[i-1].IsKeyword("INTO") || tokens[i-1].IsKeyword("AS") || tokens[i-1].IsKeyword("TABLE")) {
			continue
		}

		last := tokens[i].IdentLower()
		// Walk backward across schema.func chains.
		start := i
		for start >= 2 && tokens[start-1].Kind == TokDot && tokens[start-2].IsIdent() {
			start -= 2
		}
		var qual string
		if start == i {
			qual = last
		} else {
			var b strings.Builder
			for k := start; k <= i; k += 2 {
				if k > start {
					b.WriteByte('.')
				}
				b.WriteString(tokens[k].IdentLower())
			}
			qual = b.String()
		}

		unqualSet[last] = struct{}{}
		qualSet[qual] = struct{}{}
	}
}

// ContainsKeywordSeq reports whether tokens contain the consecutive unquoted
// keyword sequence kws (each element must be uppercase).
func ContainsKeywordSeq(tokens []Token, kws ...string) bool {
	if len(kws) == 0 || len(tokens) < len(kws) {
		return false
	}
	limit := len(tokens) - len(kws)
	for i := 0; i <= limit; i++ {
		if !tokens[i].IsKeyword(kws[0]) {
			continue
		}
		match := true
		for j := 1; j < len(kws); j++ {
			if !tokens[i+j].IsKeyword(kws[j]) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// ContainsKeyword reports whether tokens contain an unquoted keyword matching kw (uppercase).
func ContainsKeyword(tokens []Token, kw string) bool {
	for _, t := range tokens {
		if t.IsKeyword(kw) {
			return true
		}
	}
	return false
}

// HasSelectInto reports whether a SELECT in tokens has an INTO, at any
// parenthesis depth: SELECT ... INTO t. The INTO of an INSERT or a MERGE comes
// before any SELECT between the same parentheses.
func HasSelectInto(tokens []Token) bool {
	selects := []bool{false} // for each open parenthesis: a SELECT was seen
	for _, t := range tokens {
		last := len(selects) - 1
		switch {
		case t.Kind == TokLParen:
			selects = append(selects, false)
		case t.Kind == TokRParen && last > 0:
			selects = selects[:last]
		case t.IsKeyword("SELECT"):
			selects[last] = true
		case t.IsKeyword("INTO") && selects[last]:
			return true
		}
	}
	return false
}

// ContainsIdentCI reports whether any identifier token (quoted or unquoted)
// matches any of the given names case-insensitively.
func ContainsIdentCI(tokens []Token, names ...string) bool {
	if len(names) == 0 {
		return false
	}
	for _, t := range tokens {
		if !t.IsIdent() {
			continue
		}
		low := t.IdentLower()
		for _, n := range names {
			if low == n {
				return true
			}
		}
	}
	return false
}

// HasFourPartName reports whether tokens contain a 4-part dotted identifier
// sequence (e.g. server.db.schema.table or [server].[db].[schema].[table]).
// The database and the schema can be empty: server...table.
func HasFourPartName(tokens []Token) bool {
	dots := 0 // since the first part of the name
	for i, t := range tokens {
		switch {
		case t.Kind == TokDot:
			if dots > 0 || i > 0 && tokens[i-1].IsIdent() {
				dots++
			}
		case t.IsIdent() && i > 0 && tokens[i-1].Kind == TokDot:
			if dots >= 3 {
				return true
			}
		default:
			dots = 0
		}
	}
	return false
}

// --- internal helpers ---

func skipBalancedParens(tokens []Token, openIdx int) (int, bool) {
	if openIdx >= len(tokens) || tokens[openIdx].Kind != TokLParen {
		return openIdx, false
	}
	depth := 1
	i := openIdx + 1
	for i < len(tokens) && depth > 0 {
		switch tokens[i].Kind {
		case TokLParen:
			depth++
		case TokRParen:
			depth--
		}
		i++
	}
	if depth != 0 {
		return i, false
	}
	return i, true
}

// skipCTESearchCycle skips optional Postgres 14+ CTE SEARCH and CYCLE clauses:
//
//	SEARCH {BREADTH | DEPTH} FIRST BY col [, ...] SET ordercol
//	CYCLE col [, ...] SET markcol [TO val DEFAULT val] USING pathcol
func skipCTESearchCycle(tokens []Token, i int) int {
	for i < len(tokens) {
		end := ""
		switch {
		case tokens[i].IsKeyword("SEARCH"):
			end = "SET"
		case tokens[i].IsKeyword("CYCLE"):
			end = "USING"
		default:
			return i
		}
		j := i + 1
		for j < len(tokens) && !tokens[j].IsKeyword(end) && tokens[j].Kind != TokLParen {
			j++
		}
		if j+1 >= len(tokens) || !tokens[j].IsKeyword(end) || !tokens[j+1].IsIdent() {
			return i
		}
		i = j + 2
	}
	return i
}

func isSQLKeywordBeforeParen(s string) bool {
	switch s {
	case "values", "in", "exists", "case", "when", "then", "else", "end",
		"if", "while", "for", "with", "as", "on", "and", "or", "not",
		"select", "from", "where", "group", "by", "having", "order",
		"union", "intersect", "except", "all", "distinct", "any", "some",
		"using", "into", "returning", "limit", "offset", "over", "filter",
		"within", "table", "lateral", "only":
		return true
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
