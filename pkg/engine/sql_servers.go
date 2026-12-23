package engine

import (
	"slices"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/internal/lexer"
)

// sqlServerReversibility returns the worst class of sql among the servers that
// can run it: PostgreSQL, SQL Server, SQLite, MySQL and MariaDB. sqlSkeleton
// joins the comment and quote rules of all of them, so a text can hide a
// statement from it that one server runs. In `SELECT 1--1; DROP TABLE t` the
// two minus signs start a comment everywhere except in MySQL.
//
// The class does not depend on the parsers linked into the binary.
func sqlServerReversibility(sql string) ReversibilityClass {
	psql, ok := lexer.PsqlText(sql)
	mysql, certain := lexer.MySQLTexts(sql)
	class := Reversible
	if !ok || !certain {
		class = Unknown // a client command with an effect that the text does not show
	}
	class = worst(class, sqlReadingReversibility(psql, lexer.PostgresOptions))
	class = worst(class, sqlReadingReversibility(sql, lexer.MSSQLOptions))
	class = worst(class, sqlReadingReversibility(sql, lexer.SQLiteOptions))

	modes := []lexer.Options{lexer.MySQLOptions}
	if strings.Contains(sql, `\"`) {
		modes = append(modes, lexer.MySQLANSIOptions)
	}
	for _, opts := range modes {
		seen := map[string]bool{}
		for _, text := range mysql {
			// A version comment is SQL for one server and a comment for another.
			servers, err := lexer.MySQLServers(text)
			if err != nil {
				return worst(class, Unknown)
			}
			for _, server := range servers {
				// With an unclosed quote the server still runs the statements before
				// it, so the error does not matter here.
				reading, _ := server.Read(text, opts)
				if !seen[reading] {
					seen[reading] = true
					class = worst(class, sqlReadingReversibility(reading, opts))
				}
			}
		}
	}
	return class
}

// sqlReadingReversibility returns the worst class of the statements that a
// server with these lexical rules finds in sql and can run.
func sqlReadingReversibility(sql string, opts lexer.Options) ReversibilityClass {
	class := Reversible
	opts.RoutineBodies = !opts.DollarQuotes
	for _, stmt := range lexer.SplitStatements(lexer.LexOpen(sql, opts), opts.SplitGO) {
		class = worst(class, sqlSentReversibility(stmt, opts))
		if !opts.SQLiteVariables {
			continue
		}
		// An older sqlite3 shell sends the parts, everything else the whole. A
		// part such as COUNT(*) FROM t in a division is not a statement.
		for _, part := range lexer.SplitSQLiteLines(stmt) {
			if c := sqlSentReversibility(part, opts); c != Unknown || sqliteStatements[part[0].Upper] {
				class = worst(class, c)
			}
		}
	}
	return class
}

// sqliteStatements holds the words that start a statement of SQLite.
var sqliteStatements = map[string]bool{
	"ALTER": true, "ANALYZE": true, "ATTACH": true, "BEGIN": true, "COMMIT": true, "CREATE": true,
	"DELETE": true, "DETACH": true, "DROP": true, "END": true, "EXPLAIN": true, "INSERT": true,
	"PRAGMA": true, "REINDEX": true, "RELEASE": true, "REPLACE": true, "ROLLBACK": true,
	"SAVEPOINT": true, "SELECT": true, "UPDATE": true, "VACUUM": true, "VALUES": true, "WITH": true,
}

// sqlSentReversibility returns the class of one statement that a client sends,
// or Reversible when the server rejects it.
func sqlSentReversibility(stmt []lexer.Token, opts lexer.Options) ReversibilityClass {
	if sqlNeverRuns(stmt, opts) {
		return Reversible
	}
	return sqlTokensReversibility(stmt, opts)
}

// sqlRunsOn reports whether the server of a sqlguard dialect can run sql.
func sqlRunsOn(dialect, sql string) bool {
	opts, ok := lexerOptions(dialect)
	return !ok || !slices.ContainsFunc(lexer.SplitStatements(lexer.LexOpen(sql, opts), opts.SplitGO),
		func(stmt []lexer.Token) bool { return sqlNeverRuns(stmt, opts) })
}

// lexerOptions returns the lexical rules of a sqlguard dialect.
func lexerOptions(dialect string) (opts lexer.Options, ok bool) {
	switch dialect {
	case "mssql":
		return lexer.MSSQLOptions, true
	case "mysql":
		return lexer.MySQLOptions, true
	case "postgres":
		return lexer.PostgresOptions, true
	case "sqlite":
		return lexer.SQLiteOptions, true
	}
	return lexer.Options{}, false
}

// sqlNeverRuns reports whether a statement is a syntax error on the server. A
// text for another server often reads like that, and its words say nothing.
func sqlNeverRuns(stmt []lexer.Token, opts lexer.Options) bool {
	first := 0
	for first < len(stmt) && stmt[first].Kind == lexer.TokLParen {
		first++
	}
	// T-SQL runs a procedure by its name alone: [sp_who].
	if first == len(stmt) || stmt[first].Kind != lexer.TokIdent && stmt[first].Kind != lexer.TokQuotedIdent {
		return true
	}
	if !opts.SplitGO && declaresXMLNamespaces(stmt[first:]) {
		return true
	}
	if opts.HashLineComments && stmt[first].IsKeyword("X") && !(first+1 < len(stmt) && stmt[first+1].Val == ":") {
		return true // from the \gx of psql. In MariaDB x: BEGIN NOT ATOMIC is a block with a label.
	}
	depth, brackets := 0, 0
	for i, tok := range stmt {
		switch tok.Kind {
		case lexer.TokUnclosed:
			return true
		case lexer.TokLParen:
			depth++
		case lexer.TokRParen:
			depth--
		case lexer.TokOther:
			next := lexer.Token{}
			if i+1 < len(stmt) {
				next = stmt[i+1]
			}
			switch tok.Val {
			case "`":
				return true // also in PostgreSQL, which ships no such operator
			case `\`:
				// 'don\'t' OR a = 'it\'s' without backslash escapes. SQL Server could
				// also read a \ as a currency sign, with the string as its alias.
				if (next.Kind == lexer.TokString || next.IsQuoted()) && !(opts.SplitGO && startsItem(stmt[:i])) {
					return true
				}
				if opts.HashLineComments { // MySQL has only \N, which is one token
					return true
				}
			case "$":
				if next.Kind == lexer.TokOther && next.Val == "$" {
					return true
				}
			case "[":
				if opts.BacktickIdentifiers { // MySQL
					return true
				}
				// PostgreSQL has a bracket after a value or inside another one,
				// so WITH [a] AS (...), [b] AS (...) is a name of another server.
				if brackets == 0 && i > 0 && (stmt[i-1].IsKeyword("WITH") || stmt[i-1].IsKeyword("FROM") || stmt[i-1].Kind == lexer.TokComma) {
					return true
				}
				brackets++
			case "]":
				if brackets--; brackets < 0 {
					return true
				}
			}
		}
	}
	if opts.DollarQuotes && postgresRejects(stmt[first:]) {
		return true
	}
	if (opts.DollarQuotes || opts.HashLineComments) && hasWordAfterString(stmt[first:]) {
		return true
	}
	// In PostgreSQL a semicolon can stand in parentheses: CREATE RULE ... DO
	// (INSERT ...; DELETE ...).
	return depth != 0 && !opts.DollarQuotes
}

// postgresRejects reports whether a statement lacks a part that PostgreSQL
// requires. A string of MySQL often reads like that after an escaped quote:
// 'Don\'t &nbsp;update the page\n' has the statement "update the page".
func postgresRejects(stmt []lexer.Token) bool {
	// UPDATE t SET a = \N WHERE id = 1 ends at the = in psql, because an unknown
	// client command takes the rest of its line.
	if last := stmt[len(stmt)-1]; last.Kind == lexer.TokOther && last.Val == "=" {
		return true
	}
	has := func(kind lexer.TokenKind, word string) bool {
		return slices.ContainsFunc(stmt, func(tok lexer.Token) bool { return tok.Kind == kind && tok.Upper == word })
	}
	switch stmt[0].Upper {
	case "UPDATE":
		return !has(lexer.TokIdent, "SET")
	case "DELETE":
		return len(stmt) < 2 || !stmt[1].IsKeyword("FROM")
	case "CALL":
		return !has(lexer.TokLParen, "")
	case "DROP":
		return len(stmt) < 3 || !postgresObjects[stmt[1].Upper]
	}
	return false
}

// hasWordAfterString reports whether an UPDATE has a word in its SET list that
// cannot follow the string or the quoted name before it. PostgreSQL reads
// 'don\'t' from MySQL like that, and MySQL reads 'C:\', b = 'D:' like that.
func hasWordAfterString(stmt []lexer.Token) bool {
	if !stmt[0].IsKeyword("UPDATE") {
		return false
	}
	depth, set := 0, false
	for i, tok := range stmt {
		switch tok.Kind {
		case lexer.TokLParen:
			depth++
		case lexer.TokRParen:
			depth--
		case lexer.TokIdent:
			if depth != 0 {
				continue
			}
			switch {
			case tok.Upper == "SET":
				set = true
			case endsStringCheck[tok.Upper]:
				return false
			case i > 1 && stmt[i-2].Val == "{": // {`fn` CONCAT(...)} in MySQL
			case set && (stmt[i-1].Kind == lexer.TokString || stmt[i-1].IsQuoted()) && !afterString[tok.Upper]:
				return true
			}
		}
	}
	return false
}

// endsStringCheck holds the words after which more words can follow a string: a
// unit such as DAY after INTERVAL '1', an alias after RETURNING "id", and DESC
// after ORDER BY `id`.
var endsStringCheck = map[string]bool{
	"FROM": true, "INTERVAL": true, "LIMIT": true, "ORDER": true, "RETURNING": true, "WHERE": true,
}

// afterString holds the words that can follow a string or a quoted name in the
// SET list of an UPDATE in PostgreSQL or MySQL.
var afterString = map[string]bool{
	"AGAINST": true, "AND": true, "ARRAY": true, "AT": true, "BETWEEN": true, "COLLATE": true,
	"DIV": true, "ELSE": true, "END": true, "ESCAPE": true, "ILIKE": true, "IN": true, "IS": true,
	"ISNULL": true, "LIKE": true, "MEMBER": true, "MOD": true, "NOT": true, "NOTNULL": true,
	"OPERATOR": true, "OR": true, "REGEXP": true, "RLIKE": true, "SIMILAR": true, "SOUNDS": true,
	"THEN": true, "UESCAPE": true, "WHEN": true, "XOR": true,
}

// postgresObjects holds the words that can follow DROP in PostgreSQL.
var postgresObjects = map[string]bool{
	"ACCESS": true, "AGGREGATE": true, "CAST": true, "COLLATION": true, "CONVERSION": true,
	"DATABASE": true, "DOMAIN": true, "EVENT": true, "EXTENSION": true, "FOREIGN": true,
	"FUNCTION": true, "GROUP": true, "INDEX": true, "LANGUAGE": true, "MATERIALIZED": true,
	"OPERATOR": true, "OWNED": true, "POLICY": true, "PROCEDURAL": true, "PROCEDURE": true,
	"PROPERTY": true, "PUBLICATION": true, "ROLE": true, "ROUTINE": true, "RULE": true, "SCHEMA": true,
	"SEQUENCE": true, "SERVER": true, "STATISTICS": true, "SUBSCRIPTION": true, "TABLE": true,
	"TABLESPACE": true, "TEXT": true, "TRANSFORM": true, "TRIGGER": true, "TYPE": true,
	"USER": true, "VIEW": true,
}

// declaresXMLNamespaces reports whether a WITH starts with the T-SQL clause
// XMLNAMESPACES ('uri' AS n) or XMLNAMESPACES (DEFAULT 'uri'). On the other
// servers these parentheses hold column names, where neither AS nor DEFAULT can
// stand.
func declaresXMLNamespaces(stmt []lexer.Token) bool {
	if len(stmt) < 4 || !stmt[0].IsKeyword("WITH") || stmt[2].Kind != lexer.TokLParen {
		return false
	}
	for _, tok := range stmt[3:] {
		if tok.IsKeyword("AS") || tok.IsKeyword("DEFAULT") {
			return true
		}
		if tok.Kind == lexer.TokLParen || tok.Kind == lexer.TokRParen {
			return false
		}
	}
	return false
}

// sqlTokensReversibility classifies one statement. Its first word decides, as
// in the parsers. T-SQL needs no semicolon between two statements, so there
// every word counts, and so it does in a statement that is not listed here.
func sqlTokensReversibility(stmt []lexer.Token, opts lexer.Options) ReversibilityClass {
	if lexer.HasModifyingCTE(stmt) {
		return Irreversible
	}
	if opts.SplitGO {
		return worst(sqlWordsReversibility(stmt), sqlNestedWriteReversibility(stmt))
	}
	for stmt[0].Kind == lexer.TokLParen {
		stmt = stmt[1:]
	}
	if stmt[0].IsKeyword("WITH") {
		main, ok := lexer.MainKeyword(stmt)
		if !ok {
			return worst(Unknown, sqlWordsReversibility(stmt))
		}
		stmt = stmt[main:]
	}
	switch stmt[0].Upper {
	case "SELECT":
		if lexer.HasSelectInto(stmt) {
			return Recoverable
		}
		return Reversible
	case "INSERT", "REPLACE":
		return Recoverable
	case "DELETE", "UPDATE":
		code := sqlCode(stmt)
		for _, w := range sqlWordsWithDepth(code) {
			if w.depth == 0 && w.up == "WHERE" {
				if whereIsTautology(code[w.start:]) {
					break
				}
				return Recoverable
			}
		}
		return Irreversible
	}
	return sqlWordsReversibility(stmt)
}

// sqlNestedWriteReversibility classifies the writes that T-SQL allows as the
// source of an INSERT: INSERT INTO t SELECT a FROM (DELETE FROM u OUTPUT ...) x.
func sqlNestedWriteReversibility(stmt []lexer.Token) ReversibilityClass {
	class := Reversible
	for i := 2; i < len(stmt); i++ {
		if stmt[i-1].Kind != lexer.TokLParen || !stmt[i-2].IsKeyword("FROM") {
			continue
		}
		switch stmt[i].Upper {
		case "DELETE", "INSERT", "MERGE", "UPDATE":
			end := i
			for depth := 1; end < len(stmt); end++ {
				if stmt[end].Kind == lexer.TokLParen {
					depth++
				} else if stmt[end].Kind == lexer.TokRParen {
					depth--
				}
				if depth == 0 {
					break
				}
			}
			class = worst(class, sqlWordsReversibility(stmt[i:end]))
			i = end
		}
	}
	return class
}

// startsItem reports whether an item of a select list can follow the tokens. It
// can after SELECT, SELECT TOP 5, a comma or an operator, but not after a name.
func startsItem(stmt []lexer.Token) bool {
	n := len(stmt)
	if n == 0 {
		return true
	}
	switch stmt[n-1].Kind {
	case lexer.TokOther, lexer.TokComma, lexer.TokLParen, lexer.TokRParen:
		return true
	}
	switch stmt[n-1].Upper {
	case "SELECT", "DISTINCT", "ALL", "PERCENT", "TIES", "OUTPUT":
		return true
	}
	return n > 1 && stmt[n-2].IsKeyword("TOP")
}

// sqlWordsReversibility classifies a statement by all its words. SELECT ... INTO
// creates a table, or a file in MySQL.
func sqlWordsReversibility(stmt []lexer.Token) ReversibilityClass {
	class := sqlKeywordFallback(sqlCode(stmt))
	if lexer.HasSelectInto(stmt) {
		class = worst(class, Recoverable)
	}
	return class
}

// sqlCode writes the tokens with one space between them, like sqlSkeleton
// without the text of strings and quoted names. Operators such as <= stay whole.
func sqlCode(stmt []lexer.Token) string {
	var b strings.Builder
	for i, tok := range stmt {
		if i > 0 && (tok.Kind != lexer.TokOther || stmt[i-1].Kind != lexer.TokOther) {
			b.WriteByte(' ')
		}
		switch tok.Kind {
		case lexer.TokString:
			b.WriteString("''")
		case lexer.TokQuotedIdent, lexer.TokDoubleQuoted:
			b.WriteString(`""`)
		default:
			b.WriteString(tok.Val)
		}
	}
	return b.String()
}
