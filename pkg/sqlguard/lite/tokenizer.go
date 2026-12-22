package lite

import (
	"errors"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

// DialectQuirks tells the tokenizer how to recognise dialect-specific
// string and identifier syntax during the strip phase.
type DialectQuirks struct {
	// DollarQuotes enables Postgres' $tag$...$tag$ string literals.
	DollarQuotes bool
	// BacktickIdentifiers enables MySQL's `id` quoting.
	BacktickIdentifiers bool
	// BracketIdentifiers enables MSSQL's [id] quoting.
	BracketIdentifiers bool
	// DoubleQuoteIdentifiers enables ANSI "id" quoting (PG/SQLite). With
	// BacktickIdentifiers also set, "..." is read as MySQL reads it by
	// default: as a string in which a backslash escapes the next character.
	DoubleQuoteIdentifiers bool
}

// UnclosedConstructError is returned by StripCommentsAndStrings when
// a comment, string literal, quoted identifier, or dollar-quote opens
// but never closes before EOF. The classifier surfaces this as a parse
// error so the engine fail-closes.
type UnclosedConstructError string

func (e UnclosedConstructError) Error() string {
	return "unclosed " + string(e) + " before EOF"
}

func quirksToLexerOptions(q DialectQuirks) lexer.Options {
	opts := lexer.Options{
		DollarQuotes:           q.DollarQuotes,
		EscapeStrings:          q.DollarQuotes,
		BackslashStrings:       q.BacktickIdentifiers,
		BacktickIdentifiers:    q.BacktickIdentifiers,
		BracketIdentifiers:     q.BracketIdentifiers,
		BracketEscapeDoubled:   q.BracketIdentifiers,
		DoubleQuoteIdentifiers: q.DoubleQuoteIdentifiers && !q.BacktickIdentifiers,
		DoubleQuoteBackslash:   q.DoubleQuoteIdentifiers && q.BacktickIdentifiers,
		NestedBlockComments:    q.DollarQuotes || (q.BracketIdentifiers && !q.BacktickIdentifiers),
		MySQLExecComments:      q.BacktickIdentifiers,
		MySQLDashComment:       q.BacktickIdentifiers,
		HashLineComments:       q.BacktickIdentifiers,
		CarriageReturnEndsLine: q.DollarQuotes || (q.BracketIdentifiers && !q.BacktickIdentifiers),
	}
	switch {
	case q.BacktickIdentifiers:
		opts.WordStart, opts.WordInner = lexer.MySQLOptions.WordStart, lexer.MySQLOptions.WordInner
		opts.Numbers = lexer.MySQLOptions.Numbers
	case q.BracketIdentifiers:
		opts.WordStart, opts.WordInner = lexer.MSSQLOptions.WordStart, lexer.MSSQLOptions.WordInner
		opts.Numbers, opts.UnicodeSpaces = lexer.MSSQLOptions.Numbers, true
	default:
		opts.WordInner = lexer.PostgresOptions.WordInner
	}
	return opts
}

func mapLexerErr(err error) error {
	if err == nil {
		return nil
	}
	var ue lexer.UnclosedError
	if errors.As(err, &ue) {
		return UnclosedConstructError(string(ue))
	}
	return err
}

// StripCommentsAndStrings replaces comments and string literals with
// whitespace of the same length while preserving quoted identifiers
// ("ident", `ident`, [ident]) so downstream function, table, and CTE
// passes see the real identifiers.
//
// Handles:
//
//	-- line comments (MySQL requires whitespace after --)
//	# line comments (MySQL)
//	/* block comments */ (nested in PG/MSSQL, non-nested in MySQL/SQLite)
//	/*!...*/ executable comments (unwrapped in MySQL)
//	'...' string literals ('' escape; \' and \\ in MySQL)
//	E'...' escape string literals (when q.DollarQuotes / PG)
//	$tag$...$tag$ dollar-quoted literals (when q.DollarQuotes)
//	`...`, [...], "..." identifiers (validated for closing, preserved intact)
//
// Returns the stripped string and a non-nil UnclosedConstructError
// if any construct opens but never closes. Length is preserved
// byte-for-byte regardless.
func StripCommentsAndStrings(s string, q DialectQuirks) (string, error) {
	stripped, err := lexer.StripCommentsAndStrings(s, quirksToLexerOptions(q))
	return stripped, mapLexerErr(err)
}

// SplitTopLevelStatements splits a stripped SQL string on top-level
// semicolons (ignoring semicolons inside quoted identifiers or strings).
// Also recognises the T-SQL GO batch separator (its own line, case-insensitive).
func SplitTopLevelStatements(stripped string) []string {
	var out []string
	start := 0
	i := 0
	n := len(stripped)

	flush := func(end int) {
		part := strings.TrimSpace(stripped[start:end])
		if part != "" {
			out = append(out, part)
		}
	}

	for i < n {
		// Check standalone GO line at line start.
		if i == 0 || stripped[i-1] == '\n' {
			if endOfLine, isGO := matchGOLine(stripped, i); isGO {
				flush(i)
				i = endOfLine
				start = i
				continue
			}
		}

		c := stripped[i]
		switch c {
		case ';':
			flush(i)
			i++
			start = i
		case '\'':
			i = skipQuotedSpan(stripped, i+1, '\'', true)
		case '"':
			i = skipQuotedSpan(stripped, i+1, '"', true)
		case '`':
			i = skipQuotedSpan(stripped, i+1, '`', true)
		case '[':
			i = skipQuotedSpan(stripped, i+1, ']', true)
		default:
			i++
		}
	}
	flush(n)
	return out
}

func skipQuotedSpan(s string, i int, closeChar byte, doubled bool) int {
	n := len(s)
	for i < n {
		if s[i] == closeChar {
			if doubled && i+1 < n && s[i+1] == closeChar {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func matchGOLine(s string, lineStart int) (nextLine int, ok bool) {
	n := len(s)
	j := lineStart
	for j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r') {
		j++
	}
	if j+2 > n {
		return 0, false
	}
	if (s[j] != 'G' && s[j] != 'g') || (s[j+1] != 'O' && s[j+1] != 'o') {
		return 0, false
	}
	j += 2
	for j < n && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r') {
		j++
	}
	if j == n {
		return n, true
	}
	if s[j] == '\n' {
		return j + 1, true
	}
	return 0, false
}

// FirstKeyword returns the first unquoted identifier-shaped token in s,
// uppercased. Empty string if none.
func FirstKeyword(s string) string {
	tokens, err := lexer.Lex(s, lexer.GenericOptions)
	if err != nil {
		// Fall back to prefix scan for malformed fragments passed directly.
		s = strings.TrimSpace(s)
		i := 0
		for i < len(s) && (isAlpha(s[i]) || s[i] == '_') {
			i++
		}
		if i == 0 {
			return ""
		}
		return strings.ToUpper(s[:i])
	}
	return lexer.FirstKeyword(tokens)
}

// ContainsAnyCI reports whether s contains any of the substrings
// (case-insensitive).
func ContainsAnyCI(s string, needles []string) bool {
	low := strings.ToLower(s)
	for _, n := range needles {
		if strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// CollectFunctions returns the set of function-call-shaped identifiers
// (IDENT followed by `(`) in s, lowercased and de-duped. Preserves
// quoted function names ("pg_read_file", `load_file`, [my_func]) and
// filters out SQL keywords that legitimately appear before `(`.
func CollectFunctions(s string) []string {
	tokens, err := lexer.Lex(s, lexer.GenericOptions)
	if err != nil {
		return nil
	}
	unqual, _ := lexer.CollectFunctions(lexer.SplitStatements(tokens, false))
	return unqual
}

// CollectTables returns the tables that the statements in stripped name, as
// "table" or "schema.table" in lower case. The name of a CTE is left out where
// the CTE is visible. The dialect is unknown here, so rules that differ between
// dialects are read in the way that gives more tables.
func CollectTables(stripped string) []string {
	tokens, err := lexer.Lex(stripped, lexer.GenericOptions)
	if err != nil {
		return nil
	}
	return lexer.CollectTables(lexer.SplitStatements(tokens, false), lexer.GenericTables)
}

// HasModifyingCTE returns true when the stripped SQL contains a CTE
// whose body's first significant keyword is DELETE/UPDATE/INSERT/MERGE.
func HasModifyingCTE(stripped string) bool {
	tokens, err := lexer.Lex(stripped, lexer.GenericOptions)
	if err != nil {
		return false
	}
	return lexer.HasModifyingCTE(tokens)
}

// KeywordPastWith returns the first significant keyword AFTER the
// balanced CTE definitions of a WITH clause. Returns empty string if
// the WITH clause is malformed, unbalanced, or has no trailing statement
// keyword (callers must fail closed rather than falling back to SELECT).
func KeywordPastWith(stripped string) string {
	tokens, err := lexer.Lex(stripped, lexer.GenericOptions)
	if err != nil {
		return ""
	}
	kw, ok := lexer.KeywordPastWith(tokens)
	if !ok {
		return ""
	}
	return kw
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
