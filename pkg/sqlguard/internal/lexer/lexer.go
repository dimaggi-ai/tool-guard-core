// Package lexer implements a dialect-aware, token-preserving SQL lexer
// and structural analyzer shared by pkg/sqlguard/lite and pkg/sqlguard/mssql.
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
	// MySQLExecComments unwraps MySQL/MariaDB version-specific executable
	// comments (/*!...*/, /*!50000 ...*/, /*M!...*/) so their inner SQL
	// is lexed as live tokens.
	MySQLExecComments bool
	// MySQLDashComment requires whitespace/control or EOF after "--" to
	// start a line comment (MySQL rule; "--1" is double negation, not a comment).
	MySQLDashComment bool
	// HashLineComments treats "#" as starting a line comment to EOL (MySQL).
	HashLineComments bool
	// SplitGO treats standalone "GO" lines as T-SQL batch separators (MSSQL).
	SplitGO bool
}

// Dialect presets.
var (
	PostgresOptions = Options{
		DollarQuotes:           true,
		EscapeStrings:          true,
		DoubleQuoteIdentifiers: true,
		NestedBlockComments:    true,
	}

	MySQLOptions = Options{
		BackslashStrings:     true,
		BacktickIdentifiers:  true,
		DoubleQuoteBackslash: true,
		MySQLExecComments:    true,
		MySQLDashComment:     true,
		HashLineComments:     true,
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
	}

	SQLiteOptions = Options{
		DoubleQuoteIdentifiers: true,
		BracketIdentifiers:     true,
	}

	MSSQLOptions = Options{
		DoubleQuoteIdentifiers: true,
		BracketIdentifiers:     true,
		BracketEscapeDoubled:   true,
		NestedBlockComments:    true,
		SplitGO:                true,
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
	}
)

// UnclosedError reports an unterminated comment, string literal, or
// quoted identifier that reached EOF before closing.
type UnclosedError string

func (e UnclosedError) Error() string {
	return "unclosed " + string(e) + " before EOF"
}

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
)

// Token represents a single lexed SQL token.
type Token struct {
	Kind  TokenKind
	Val   string // unquoted text for identifiers; raw text for punctuation
	Upper string // uppercase Val for unquoted TokIdent ONLY; empty for quoted/other
	Line  int    // 0-based line number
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
	tokens := make([]Token, 0, min(len(s)/4+8, 1024))
	line := 0
	execCommentDepth := 0
	i := 0
	n := len(s)

	for i < n {
		c := s[i]

		// 1. Whitespace
		if isSpace(c) {
			if c == '\n' {
				line++
			}
			i++
			continue
		}

		// 2. Line comment: --
		if c == '-' && i+1 < n && s[i+1] == '-' {
			if !opts.MySQLDashComment || i+2 == n || isMySQLCommentSpace(s[i+2]) {
				i += 2
				for i < n && s[i] != '\n' {
					i++
				}
				continue
			}
		}

		// 3. MySQL # line comment
		if opts.HashLineComments && c == '#' {
			i++
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}

		// 4. Block comment /* ... */ or MySQL executable comment /*! ... */
		if c == '/' && i+1 < n && s[i+1] == '*' {
			if opts.MySQLExecComments {
				if advance := mysqlExecCommentOpenerLen(s, i); advance > 0 {
					execCommentDepth++
					i += advance
					continue
				}
			}
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if opts.NestedBlockComments && i+1 < n && s[i] == '/' && s[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if i+1 < n && s[i] == '*' && s[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				if s[i] == '\n' {
					line++
				}
				i++
			}
			if depth > 0 {
				return nil, UnclosedError("block comment")
			}
			continue
		}

		// 5. Closing */ of a MySQL executable comment
		if execCommentDepth > 0 && c == '*' && i+1 < n && s[i+1] == '/' {
			execCommentDepth--
			i += 2
			continue
		}

		// 6. Postgres E'...' / e'...' escape string
		if opts.EscapeStrings && (c == 'E' || c == 'e') && i+1 < n && s[i+1] == '\'' {
			startLine := line
			i += 2
			closed := false
			for i < n {
				ch := s[i]
				if ch == '\\' {
					if i+1 >= n {
						return nil, UnclosedError("escape string literal")
					}
					if s[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if ch == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				if ch == '\n' {
					line++
				}
				i++
			}
			if !closed {
				return nil, UnclosedError("escape string literal")
			}
			tokens = append(tokens, Token{Kind: TokString, Line: startLine})
			continue
		}

		// 7. Single-quoted string literal '...'
		if c == '\'' {
			startLine := line
			i++
			closed := false
			for i < n {
				ch := s[i]
				if opts.BackslashStrings && ch == '\\' {
					if i+1 >= n {
						return nil, UnclosedError("string literal")
					}
					if s[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if ch == '\'' {
					if i+1 < n && s[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				if ch == '\n' {
					line++
				}
				i++
			}
			if !closed {
				return nil, UnclosedError("string literal")
			}
			tokens = append(tokens, Token{Kind: TokString, Line: startLine})
			continue
		}

		// 8. Postgres dollar-quoted string $tag$...$tag$
		if opts.DollarQuotes && c == '$' {
			if tag, tagEnd, ok := scanDollarTag(s, i); ok {
				startLine := line
				bodyStart := tagEnd
				idx := strings.Index(s[bodyStart:], tag)
				if idx < 0 {
					return nil, UnclosedError("dollar-quoted string " + tag)
				}
				line += strings.Count(s[bodyStart:bodyStart+idx], "\n")
				i = bodyStart + idx + len(tag)
				tokens = append(tokens, Token{Kind: TokString, Line: startLine})
				continue
			}
		}

		// 9. Backtick identifier `...` (MySQL)
		if opts.BacktickIdentifiers && c == '`' {
			startLine := line
			val, next, lines, ok := scanDelimitedIdent(s, i+1, '`', true, false)
			if !ok {
				return nil, UnclosedError("backtick identifier")
			}
			line += lines
			i = next
			tokens = append(tokens, Token{Kind: TokQuotedIdent, Val: val, Line: startLine})
			continue
		}

		// 10. Bracket identifier [...] (MSSQL / SQLite)
		if opts.BracketIdentifiers && c == '[' {
			startLine := line
			val, next, lines, ok := scanDelimitedIdent(s, i+1, ']', opts.BracketEscapeDoubled, false)
			if !ok {
				return nil, UnclosedError("bracket identifier")
			}
			line += lines
			i = next
			tokens = append(tokens, Token{Kind: TokQuotedIdent, Val: val, Line: startLine})
			continue
		}

		// 11. Double-quoted identifier / literal "..."
		if (opts.DoubleQuoteIdentifiers || opts.DoubleQuoteBackslash) && c == '"' {
			startLine := line
			val, next, lines, ok := scanDelimitedIdent(s, i+1, '"', true, opts.DoubleQuoteBackslash)
			if !ok {
				if opts.DoubleQuoteBackslash {
					return nil, UnclosedError("double-quoted literal")
				}
				return nil, UnclosedError("double-quoted identifier")
			}
			line += lines
			i = next
			kind := TokQuotedIdent
			if opts.DoubleQuoteBackslash {
				kind = TokDoubleQuoted
			}
			tokens = append(tokens, Token{Kind: kind, Val: val, Line: startLine})
			continue
		}

		// 12. Structural punctuation
		switch c {
		case '(':
			tokens = append(tokens, Token{Kind: TokLParen, Val: "(", Line: line})
			i++
			continue
		case ')':
			tokens = append(tokens, Token{Kind: TokRParen, Val: ")", Line: line})
			i++
			continue
		case ',':
			tokens = append(tokens, Token{Kind: TokComma, Val: ",", Line: line})
			i++
			continue
		case ';':
			tokens = append(tokens, Token{Kind: TokSemicolon, Val: ";", Line: line})
			i++
			continue
		case '.':
			tokens = append(tokens, Token{Kind: TokDot, Val: ".", Line: line})
			i++
			continue
		}

		// 13. Numeric literal
		if c >= '0' && c <= '9' {
			j := i + 1
			for j < n && ((s[j] >= '0' && s[j] <= '9') || s[j] == '_') {
				j++
			}
			tokens = append(tokens, Token{Kind: TokNumber, Val: s[i:j], Line: line})
			i = j
			continue
		}

		// 14. Unquoted identifier or keyword
		if isIdentStart(c) {
			j := i + 1
			for j < n && isIdentCont(s[j]) {
				j++
			}
			raw := s[i:j]
			tokens = append(tokens, Token{
				Kind:  TokIdent,
				Val:   raw,
				Upper: strings.ToUpper(raw),
				Line:  line,
			})
			i = j
			continue
		}

		// 15. Any other single symbol/operator
		tokens = append(tokens, Token{Kind: TokOther, Val: s[i : i+1], Line: line})
		i++
	}

	if execCommentDepth > 0 {
		return nil, UnclosedError("executable comment")
	}
	return tokens, nil
}

// StripCommentsAndStrings erases comments and string literals to spaces
// (preserving newlines and byte length) while PRESERVING quoted identifiers
// intact (and failing closed with UnclosedError if any comment, string, or
// quoted identifier is unterminated). For MySQL executable comments, the
// opener (/*!50000) and closer (*/) are replaced with spaces so the inner
// SQL body remains visible.
func StripCommentsAndStrings(s string, opts Options) (string, error) {
	out := []byte(s)
	n := len(out)
	execCommentDepth := 0
	i := 0

	for i < n {
		c := out[i]

		// -- line comment
		if c == '-' && i+1 < n && out[i+1] == '-' {
			if !opts.MySQLDashComment || i+2 == n || isMySQLCommentSpace(out[i+2]) {
				for i < n && out[i] != '\n' {
					out[i] = ' '
					i++
				}
				continue
			}
		}

		// # line comment (MySQL)
		if opts.HashLineComments && c == '#' {
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
			continue
		}

		// /* block comment or /*! executable comment
		if c == '/' && i+1 < n && out[i+1] == '*' {
			if opts.MySQLExecComments {
				if advance := mysqlExecCommentOpenerLen(s, i); advance > 0 {
					for k := i; k < i+advance; k++ {
						out[k] = ' '
					}
					execCommentDepth++
					i += advance
					continue
				}
			}
			depth := 1
			out[i] = ' '
			out[i+1] = ' '
			i += 2
			for i < n && depth > 0 {
				if opts.NestedBlockComments && i+1 < n && out[i] == '/' && out[i+1] == '*' {
					depth++
					out[i] = ' '
					out[i+1] = ' '
					i += 2
					continue
				}
				if i+1 < n && out[i] == '*' && out[i+1] == '/' {
					depth--
					out[i] = ' '
					out[i+1] = ' '
					i += 2
					continue
				}
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			if depth > 0 {
				return string(out), UnclosedError("block comment")
			}
			continue
		}

		// Closing */ of MySQL executable comment
		if execCommentDepth > 0 && c == '*' && i+1 < n && out[i+1] == '/' {
			out[i] = ' '
			out[i+1] = ' '
			execCommentDepth--
			i += 2
			continue
		}

		// Postgres E'...' / e'...' escape string (only at token boundary)
		if opts.EscapeStrings && (c == 'E' || c == 'e') && i+1 < n && out[i+1] == '\'' &&
			(i == 0 || !isIdentCont(s[i-1])) {
			out[i] = ' '
			out[i+1] = ' '
			i += 2
			closed := false
			for i < n {
				if out[i] == '\\' {
					if i+1 >= n {
						return string(out), UnclosedError("escape string literal")
					}
					out[i] = ' '
					if out[i+1] != '\n' {
						out[i+1] = ' '
					}
					i += 2
					continue
				}
				if out[i] == '\'' {
					if i+1 < n && out[i+1] == '\'' {
						out[i] = ' '
						out[i+1] = ' '
						i += 2
						continue
					}
					out[i] = ' '
					i++
					closed = true
					break
				}
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			if !closed {
				return string(out), UnclosedError("escape string literal")
			}
			continue
		}

		// '...' string literal
		if c == '\'' {
			out[i] = ' '
			i++
			closed := false
			for i < n {
				if opts.BackslashStrings && out[i] == '\\' {
					if i+1 >= n {
						return string(out), UnclosedError("string literal")
					}
					out[i] = ' '
					if out[i+1] != '\n' {
						out[i+1] = ' '
					}
					i += 2
					continue
				}
				if out[i] == '\'' {
					if i+1 < n && out[i+1] == '\'' {
						out[i] = ' '
						out[i+1] = ' '
						i += 2
						continue
					}
					out[i] = ' '
					i++
					closed = true
					break
				}
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			if !closed {
				return string(out), UnclosedError("string literal")
			}
			continue
		}

		// $tag$...$tag$ dollar-quoted string
		if opts.DollarQuotes && c == '$' {
			if tag, tagEnd, ok := scanDollarTag(s, i); ok {
				for k := i; k < tagEnd; k++ {
					out[k] = ' '
				}
				idx := strings.Index(s[tagEnd:], tag)
				if idx < 0 {
					return string(out), UnclosedError("dollar-quoted string " + tag)
				}
				end := tagEnd + idx + len(tag)
				for k := tagEnd; k < end; k++ {
					if out[k] != '\n' {
						out[k] = ' '
					}
				}
				i = end
				continue
			}
		}

		// Quoted identifiers: validate closing, PRESERVE intact!
		if opts.BacktickIdentifiers && c == '`' {
			_, next, _, ok := scanDelimitedIdent(s, i+1, '`', true, false)
			if !ok {
				return string(out), UnclosedError("backtick identifier")
			}
			i = next
			continue
		}
		if opts.BracketIdentifiers && c == '[' {
			_, next, _, ok := scanDelimitedIdent(s, i+1, ']', opts.BracketEscapeDoubled, false)
			if !ok {
				return string(out), UnclosedError("bracket identifier")
			}
			i = next
			continue
		}
		if (opts.DoubleQuoteIdentifiers || opts.DoubleQuoteBackslash) && c == '"' {
			_, next, _, ok := scanDelimitedIdent(s, i+1, '"', true, opts.DoubleQuoteBackslash)
			if !ok {
				if opts.DoubleQuoteBackslash {
					return string(out), UnclosedError("double-quoted literal")
				}
				return string(out), UnclosedError("double-quoted identifier")
			}
			i = next
			continue
		}

		i++
	}

	if execCommentDepth > 0 {
		return string(out), UnclosedError("executable comment")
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
			if i > start {
				out = append(out, tokens[start:i])
			}
			start = i + 1
			continue
		}
		if splitGO && tokens[i].IsKeyword("GO") {
			prevSameLine := i > 0 && tokens[i-1].Line == tokens[i].Line
			nextSameLine := i+1 < len(tokens) && tokens[i+1].Line == tokens[i].Line
			if !prevSameLine && !nextSameLine {
				if i > start {
					out = append(out, tokens[start:i])
				}
				start = i + 1
			}
		}
	}
	if start < len(tokens) {
		out = append(out, tokens[start:])
	}
	return out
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

// KeywordPastWith walks past a WITH [RECURSIVE] CTE list and returns the
// upper-cased top-level keyword of the main statement following the CTEs.
// Returns ("", false) on any malformed, unbalanced, or ambiguous WITH
// clause so callers fail closed instead of defaulting to SELECT.
func KeywordPastWith(tokens []Token) (string, bool) {
	if len(tokens) == 0 || !tokens[0].IsKeyword("WITH") {
		return "", false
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
				return "", false
			}
			i++
			// Optional column list: (col1, col2, ...)
			if i < len(tokens) && tokens[i].Kind == TokLParen {
				next, ok := skipBalancedParens(tokens, i)
				if !ok {
					return "", false
				}
				i = next
			}
			// Mandatory AS keyword.
			if i >= len(tokens) || !tokens[i].IsKeyword("AS") {
				return "", false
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
				return "", false
			}
			next, ok := skipBalancedParens(tokens, i)
			if !ok {
				return "", false
			}
			i = next
			consumedCTE = true

			// Optional Postgres 14+ SEARCH ... SET <col> and CYCLE ... USING <col> clauses.
			i = skipCTESearchCycle(tokens, i)

			// Comma introduces another CTE; require that a CTE follows.
			if i < len(tokens) && tokens[i].Kind == TokComma {
				i++
				if i >= len(tokens) {
					return "", false
				}
				continue
			}
			break
		}
		if !consumedCTE {
			return "", false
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
			return tokens[i].Upper, true
		}
		return "", false
	}
	return "", false
}

// HasModifyingCTE reports whether tokens contain any CTE definition
// (AS [[NOT] MATERIALIZED] (...)) whose body starts with DELETE, UPDATE,
// INSERT, or MERGE.
func HasModifyingCTE(tokens []Token) bool {
	for i := 0; i < len(tokens); i++ {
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
		k := j + 1
		for k < len(tokens) && tokens[k].Kind == TokLParen {
			k++
		}
		if k < len(tokens) && tokens[k].Kind == TokIdent {
			switch tokens[k].Upper {
			case "DELETE", "UPDATE", "INSERT", "MERGE":
				return true
			}
		}
	}
	return false
}

// CollectFunctions extracts all function-call names (ident followed by "(")
// from tokens, returning sorted, deduplicated unqualified and qualified lists.
// SQL keywords that precede "(" (IN, VALUES, EXISTS, etc.) and CTE definition
// names with column lists (WITH x(a) AS (...)) are excluded.
func CollectFunctions(tokens []Token) (unqualified []string, qualified []string) {
	cteDefPos := collectCTEDefPositions(tokens)
	unqualSet := make(map[string]struct{})
	qualSet := make(map[string]struct{})

	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i+1].Kind != TokLParen {
			continue
		}
		if !tokens[i].IsIdent() {
			continue
		}
		if _, isCTEDef := cteDefPos[i]; isCTEDef {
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

	return sortedKeys(unqualSet), sortedKeys(qualSet)
}

// CollectTables extracts referenced table names (unqualified or dotted
// schema.table) from FROM, JOIN, INTO, UPDATE, TABLE, USING, TRUNCATE,
// COPY, and MERGE clauses. CTE names declared in WITH clauses are excluded
// when referenced unqualified.
func CollectTables(tokens []Token) []string {
	cteNames := collectCTENames(tokens)
	seen := make(map[string]struct{})
	var out []string

	add := func(name string, quoted bool) {
		if name == "" {
			return
		}
		if !quoted && !strings.Contains(name, ".") && isTableNoiseToken(name) {
			return
		}
		if !strings.Contains(name, ".") {
			if _, isCTE := cteNames[name]; isCTE {
				return
			}
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t.Kind != TokIdent {
			continue
		}
		switch t.Upper {
		case "FROM":
			if isExprFrom(tokens, i) {
				continue
			}
			j := i + 1
			for j < len(tokens) {
				for j < len(tokens) && isTableModifier(tokens[j]) {
					j++
				}
				if j >= len(tokens) {
					break
				}
				if tokens[j].Kind == TokLParen {
					// Subquery in FROM; skip past its balanced parens to check for comma-join.
					next, ok := skipBalancedParens(tokens, j)
					if !ok {
						break
					}
					j = skipOptionalAlias(tokens, next)
					if j < len(tokens) && tokens[j].Kind == TokComma {
						j++
						continue
					}
					break
				}
				if !tokens[j].IsIdent() {
					break
				}
				name, quoted, next := readDottedIdent(tokens, j)
				// Table-valued function in FROM (e.g. FROM dblink(...)) — not a table.
				if next < len(tokens) && tokens[next].Kind == TokLParen {
					afterCall, ok := skipBalancedParens(tokens, next)
					if !ok {
						break
					}
					j = skipOptionalAlias(tokens, afterCall)
				} else {
					add(name, quoted)
					j = skipOptionalAlias(tokens, next)
				}
				if j < len(tokens) && tokens[j].Kind == TokComma {
					j++
					continue
				}
				break
			}

		case "JOIN":
			j := i + 1
			for j < len(tokens) && isTableModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, next := readDottedIdent(tokens, j)
				if next >= len(tokens) || tokens[next].Kind != TokLParen {
					add(name, quoted)
				}
			}

		case "INTO":
			// Skip SELECT ... INTO OUTFILE / DUMPFILE (file paths, not tables).
			j := i + 1
			for j < len(tokens) && isIntoModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, _ := readDottedIdent(tokens, j)
				add(name, quoted)
			}

		case "UPDATE":
			// Skip row-locking "FOR UPDATE" and upsert "DO UPDATE SET".
			if i > 0 && (tokens[i-1].IsKeyword("FOR") || tokens[i-1].IsKeyword("DO")) {
				continue
			}
			j := i + 1
			for j < len(tokens) && isTableModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, _ := readDottedIdent(tokens, j)
				add(name, quoted)
			}

		case "TABLE":
			// Handles TABLE pg_authid, DROP TABLE [IF EXISTS] t, CREATE TABLE [IF NOT EXISTS] t,
			// TRUNCATE TABLE t, ALTER TABLE t.
			j := skipIfExists(tokens, i+1)
			for j < len(tokens) && isTableModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, _ := readDottedIdent(tokens, j)
				add(name, quoted)
			}

		case "USING":
			// Handles MERGE ... USING src and DELETE ... USING src; skips JOIN ... USING (col).
			j := i + 1
			for j < len(tokens) && isTableModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, next := readDottedIdent(tokens, j)
				if next >= len(tokens) || tokens[next].Kind != TokLParen {
					add(name, quoted)
				}
			}

		case "TRUNCATE":
			j := i + 1
			if j < len(tokens) && tokens[j].IsKeyword("TABLE") {
				j++
			}
			for j < len(tokens) && isTableModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, _ := readDottedIdent(tokens, j)
				add(name, quoted)
			}

		case "COPY":
			j := i + 1
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, _ := readDottedIdent(tokens, j)
				add(name, quoted)
			}

		case "MERGE":
			j := i + 1
			if j < len(tokens) && tokens[j].IsKeyword("INTO") {
				j++
			}
			for j < len(tokens) && isTableModifier(tokens[j]) {
				j++
			}
			if j < len(tokens) && tokens[j].IsIdent() {
				name, quoted, _ := readDottedIdent(tokens, j)
				add(name, quoted)
			}
		}
	}

	return out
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

// HasTopLevelKeyword reports whether tokens contain an unquoted keyword matching
// kw (uppercase) at parenthesis depth 0.
func HasTopLevelKeyword(tokens []Token, kw string) bool {
	depth := 0
	for _, t := range tokens {
		switch t.Kind {
		case TokLParen:
			depth++
		case TokRParen:
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && t.IsKeyword(kw) {
				return true
			}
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
func HasFourPartName(tokens []Token) bool {
	for i := 0; i+6 < len(tokens); i++ {
		if tokens[i].IsIdent() &&
			tokens[i+1].Kind == TokDot &&
			tokens[i+2].IsIdent() &&
			tokens[i+3].Kind == TokDot &&
			tokens[i+4].IsIdent() &&
			tokens[i+5].Kind == TokDot &&
			tokens[i+6].IsIdent() {
			return true
		}
	}
	return false
}

// --- internal helpers ---

func mysqlExecCommentOpenerLen(s string, i int) int {
	// s[i] == '/' && s[i+1] == '*'
	n := len(s)
	j := i + 2
	if j < n && s[j] == '!' {
		j++
	} else if j+1 < n && (s[j] == 'M' || s[j] == 'm') && s[j+1] == '!' {
		// MariaDB executable comment /*M! ... */ or /*M!100500 ... */
		j += 2
	} else {
		return 0
	}
	for j < n && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	return j - i
}

// scanDollarTag checks whether s[i:] starts a valid PostgreSQL dollar-quote
// tag ($tag$ or $$). Per PG grammar, non-empty tags must start with
// [A-Za-z_] (or non-ASCII >= 0x80) and continue with [A-Za-z0-9_] (or >= 0x80).
// No dots, '@', '#', or leading digits ($1 is a positional parameter).
func scanDollarTag(s string, i int) (tag string, end int, ok bool) {
	n := len(s)
	if i+1 >= n {
		return "", 0, false
	}
	if s[i+1] == '$' {
		return "$$", i + 2, true
	}
	if !isDollarTagStart(s[i+1]) {
		return "", 0, false
	}
	j := i + 2
	for j < n && isDollarTagCont(s[j]) {
		j++
	}
	if j < n && s[j] == '$' {
		return s[i : j+1], j + 1, true
	}
	return "", 0, false
}

// scanDelimitedIdent scans a quoted identifier/literal starting immediately
// after the opening delimiter. Supports doubled-delimiter escapes (when
// doubledEscape is true) and backslash escapes (when backslashEscape is true).
func scanDelimitedIdent(s string, start int, closeChar byte, doubledEscape, backslashEscape bool) (val string, next int, lines int, ok bool) {
	n := len(s)
	i := start
	hasEscape := false
	for i < n {
		c := s[i]
		if backslashEscape && c == '\\' {
			if i+1 >= n {
				return "", 0, 0, false
			}
			hasEscape = true
			if s[i+1] == '\n' {
				lines++
			}
			i += 2
			continue
		}
		if c == closeChar {
			if doubledEscape && i+1 < n && s[i+1] == closeChar {
				hasEscape = true
				i += 2
				continue
			}
			if !hasEscape {
				return s[start:i], i + 1, lines, true
			}
			// Slow path: unescape into builder.
			var b strings.Builder
			b.Grow(i - start)
			for k := start; k < i; {
				if backslashEscape && s[k] == '\\' && k+1 < i {
					b.WriteByte(s[k+1])
					k += 2
					continue
				}
				if doubledEscape && s[k] == closeChar && k+1 < i && s[k+1] == closeChar {
					b.WriteByte(closeChar)
					k += 2
					continue
				}
				b.WriteByte(s[k])
				k++
			}
			return b.String(), i + 1, lines, true
		}
		if c == '\n' {
			lines++
		}
		i++
	}
	return "", 0, 0, false
}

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
		if tokens[i].IsKeyword("SEARCH") {
			j := i + 1
			for j < len(tokens) && !tokens[j].IsKeyword("SET") {
				j++
			}
			if j+1 < len(tokens) && tokens[j].IsKeyword("SET") && tokens[j+1].IsIdent() {
				i = j + 2
				continue
			}
			break
		}
		if tokens[i].IsKeyword("CYCLE") {
			j := i + 1
			for j < len(tokens) && !tokens[j].IsKeyword("USING") {
				j++
			}
			if j+1 < len(tokens) && tokens[j].IsKeyword("USING") && tokens[j+1].IsIdent() {
				i = j + 2
				continue
			}
			break
		}
		break
	}
	return i
}

func collectCTENames(tokens []Token) map[string]struct{} {
	out := make(map[string]struct{})
	walkCTEDefs(tokens, func(nameIdx int) {
		out[tokens[nameIdx].IdentLower()] = struct{}{}
	})
	return out
}

func collectCTEDefPositions(tokens []Token) map[int]struct{} {
	out := make(map[int]struct{})
	walkCTEDefs(tokens, func(nameIdx int) {
		out[nameIdx] = struct{}{}
	})
	return out
}

func walkCTEDefs(tokens []Token, onName func(idx int)) {
	for i := 0; i < len(tokens); i++ {
		if !tokens[i].IsKeyword("WITH") {
			continue
		}
		j := i + 1
		if j < len(tokens) && tokens[j].IsKeyword("RECURSIVE") {
			j++
		}
		for j < len(tokens) {
			if !tokens[j].IsIdent() || tokens[j].IsKeyword("AS") {
				break
			}
			nameIdx := j
			j++
			if j < len(tokens) && tokens[j].Kind == TokLParen {
				next, ok := skipBalancedParens(tokens, j)
				if !ok {
					break
				}
				j = next
			}
			if j >= len(tokens) || !tokens[j].IsKeyword("AS") {
				break
			}
			onName(nameIdx)
			j++
			if j < len(tokens) && tokens[j].IsKeyword("NOT") {
				j++
			}
			if j < len(tokens) && tokens[j].IsKeyword("MATERIALIZED") {
				j++
			}
			if j >= len(tokens) || tokens[j].Kind != TokLParen {
				break
			}
			next, ok := skipBalancedParens(tokens, j)
			if !ok {
				break
			}
			j = skipCTESearchCycle(tokens, next)
			if j < len(tokens) && tokens[j].Kind == TokComma {
				j++
				continue
			}
			break
		}
	}
}

func readDottedIdent(tokens []Token, idx int) (name string, quoted bool, next int) {
	if idx >= len(tokens) || !tokens[idx].IsIdent() {
		return "", false, idx
	}
	quoted = tokens[idx].IsQuoted()
	if idx+2 >= len(tokens) || tokens[idx+1].Kind != TokDot || !tokens[idx+2].IsIdent() {
		return tokens[idx].IdentLower(), quoted, idx + 1
	}
	var b strings.Builder
	b.WriteString(tokens[idx].IdentLower())
	i := idx + 1
	for i+1 < len(tokens) && tokens[i].Kind == TokDot && tokens[i+1].IsIdent() {
		b.WriteByte('.')
		b.WriteString(tokens[i+1].IdentLower())
		if tokens[i+1].IsQuoted() {
			quoted = true
		}
		i += 2
	}
	return b.String(), quoted, i
}

// skipOptionalAlias advances past an optional table alias ([AS] alias [(cols)])
// after a FROM table item so comma-separated table lists can be parsed.
func skipOptionalAlias(tokens []Token, i int) int {
	if i >= len(tokens) {
		return i
	}
	if tokens[i].IsKeyword("AS") {
		if i+1 < len(tokens) && tokens[i+1].IsIdent() {
			i += 2
			if i < len(tokens) && tokens[i].Kind == TokLParen {
				if next, ok := skipBalancedParens(tokens, i); ok {
					i = next
				}
			}
		}
		return i
	}
	if tokens[i].IsIdent() && !isClauseBoundary(tokens[i]) {
		i++
		if i < len(tokens) && tokens[i].Kind == TokLParen {
			if next, ok := skipBalancedParens(tokens, i); ok {
				i = next
			}
		}
	}
	return i
}

func skipIfExists(tokens []Token, i int) int {
	if i < len(tokens) && tokens[i].IsKeyword("IF") {
		j := i + 1
		if j < len(tokens) && tokens[j].IsKeyword("NOT") {
			j++
		}
		if j < len(tokens) && tokens[j].IsKeyword("EXISTS") {
			return j + 1
		}
	}
	return i
}

// isExprFrom reports whether tokens[fromIdx] ("FROM") is the expression-level
// FROM inside EXTRACT(field FROM expr), TRIM(... FROM expr), SUBSTRING(s FROM n),
// or OVERLAY(s PLACING ... FROM n) rather than a table-introducing FROM clause.
func isExprFrom(tokens []Token, fromIdx int) bool {
	depth := 0
	limit := fromIdx - 16
	if limit < 0 {
		limit = 0
	}
	for k := fromIdx - 1; k >= limit; k-- {
		switch tokens[k].Kind {
		case TokRParen:
			depth++
		case TokLParen:
			if depth == 0 {
				if k > 0 && tokens[k-1].Kind == TokIdent {
					switch tokens[k-1].Upper {
					case "EXTRACT", "TRIM", "SUBSTRING", "OVERLAY":
						return true
					}
				}
				return false
			}
			depth--
		default:
			if depth == 0 && (tokens[k].IsKeyword("SELECT") || tokens[k].IsKeyword("DELETE")) {
				return false
			}
		}
	}
	return false
}

func isClauseBoundary(t Token) bool {
	if t.Kind != TokIdent {
		return false
	}
	switch t.Upper {
	case "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "NATURAL",
		"OUTER", "STRAIGHT_JOIN", "ON", "USING", "GROUP", "ORDER", "HAVING",
		"LIMIT", "OFFSET", "FETCH", "FOR", "UNION", "INTERSECT", "EXCEPT",
		"SET", "VALUES", "RETURNING", "WINDOW", "INTO", "WITH", "QUALIFY",
		"PREWHERE", "SETTINGS":
		return true
	}
	return false
}

func isTableModifier(t Token) bool {
	if t.Kind != TokIdent {
		return false
	}
	switch t.Upper {
	case "LATERAL", "ONLY", "OUTER", "INNER", "CROSS", "FULL", "LEFT", "RIGHT",
		"NATURAL", "TEMP", "TEMPORARY", "UNLOGGED", "GLOBAL", "LOCAL":
		return true
	}
	return false
}

func isIntoModifier(t Token) bool {
	if t.Kind != TokIdent {
		return false
	}
	switch t.Upper {
	case "TEMP", "TEMPORARY", "UNLOGGED", "TABLE", "ONLY":
		return true
	}
	return false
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

func isTableNoiseToken(tok string) bool {
	switch tok {
	case "select", "with", "values", "case", "when", "exists", "null",
		"true", "false", "where", "having", "group", "order", "limit",
		"by", "as", "on", "using", "set", "default", "return",
		"returning", "fetch", "for", "update", "into", "program",
		"outfile", "dumpfile", "stdin", "stdout":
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

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func isMySQLCommentSpace(b byte) bool {
	return isSpace(b) || b == 0
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isIdentStart(b byte) bool {
	return isAlpha(b) || b == '_' || b == '@' || b == '#' || b >= 0x80
}

func isIdentCont(b byte) bool {
	return isAlpha(b) || (b >= '0' && b <= '9') || b == '_' || b == '@' || b == '#' || b >= 0x80
}

func isDollarTagStart(b byte) bool {
	return isAlpha(b) || b == '_' || b >= 0x80
}

func isDollarTagCont(b byte) bool {
	return isAlpha(b) || (b >= '0' && b <= '9') || b == '_' || b >= 0x80
}
