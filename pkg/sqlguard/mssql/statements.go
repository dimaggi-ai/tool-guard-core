package mssql

import (
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/internal/lexer"
)

// splitBatch divides tokens into statements where T-SQL needs no semicolon:
// `SELECT 1 DROP TABLE t` is two statements. A new one starts at a reserved
// word that can start a statement and stands outside parentheses. A reserved
// word cannot be an unquoted name, so the only exceptions are the clauses that
// use such a word (see startsStatement).
func splitBatch(tokens []lexer.Token) [][]lexer.Token {
	var out [][]lexer.Token
	for tokens = skipContext(tokens); len(tokens) > 0; {
		end := statementEnd(tokens)
		out = append(out, tokens[:end])
		tokens = tokens[end:]
	}
	return out
}

// balanced reports whether every parenthesis has its partner.
func balanced(tokens []lexer.Token) bool {
	depth := 0
	for _, t := range tokens {
		switch t.Kind {
		case lexer.TokLParen:
			depth++
		case lexer.TokRParen:
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func statementEnd(tokens []lexer.Token) int {
	st := statement{tokens: tokens}
	if tokens[0].IsKeyword("WITH") {
		main, ok := lexer.MainKeyword(tokens)
		if !ok {
			return len(tokens) // Classify reports the malformed clause
		}
		st.main = main
	}
	for st.main+1 < len(tokens) && st.openParen(st.main) { // (SELECT ...)
		st.main++
	}
	depth, cases := 0, 0
	for i := st.main - 1; i >= 0 && st.openParen(i); i-- {
		depth++
	}
	// A module is the only statement in its batch, and SQL Server rejects a
	// MERGE without a semicolon at its end.
	if tokens[st.main].IsKeyword("MERGE") || st.module() != "" {
		return len(tokens)
	}
	for i := st.main + 1; i < len(tokens); i++ {
		switch tokens[i].Kind {
		case lexer.TokLParen:
			depth++
		case lexer.TokRParen:
			depth--
		case lexer.TokIdent:
			// No statement can start in CASE ... END.
			if tokens[i].Upper == "CASE" {
				cases++
			} else if cases > 0 {
				if tokens[i].Upper == "END" {
					cases--
				}
				continue
			}
			if depth == 0 && st.startsStatement(i) {
				return i
			}
			if tokens[i].Upper == "SELECT" { // INSERT INTO t (SELECT ...)
				st.source = true
			}
		}
	}
	return len(tokens)
}

// statement is the statement being scanned.
type statement struct {
	tokens []lexer.Token
	main   int // index of the keyword that names the statement

	source  bool // an INSERT has its VALUES or SELECT
	clause  bool // an UPDATE or ALTER has its SET, or an ALTER its MERGE
	grantee bool // a GRANT, DENY or REVOKE has its TO or FROM
}

// word returns the unquoted word at index i in upper case, or "".
func (st *statement) word(i int) string {
	if i < 0 || i >= len(st.tokens) {
		return ""
	}
	return st.tokens[i].Upper
}

func (st *statement) is(i int, kind lexer.TokenKind) bool {
	return i >= 0 && i < len(st.tokens) && st.tokens[i].Kind == kind
}

func (st *statement) openParen(i int) bool { return st.is(i, lexer.TokLParen) }

func (st *statement) isVariable(i int) bool { return strings.HasPrefix(st.word(i), "@") }

func (st *statement) isValue(i int) bool { return st.is(i, lexer.TokNumber) || st.isVariable(i) }

// skipNames returns the index after a list of names that starts at index i:
// a, b.c, [d].
func (st *statement) skipNames(i int) int {
	for i < len(st.tokens) && st.tokens[i].IsIdent() {
		i++
		if !st.is(i, lexer.TokDot) && !st.is(i, lexer.TokComma) {
			break
		}
		for st.is(i, lexer.TokDot) || st.is(i, lexer.TokComma) {
			i++
		}
	}
	return i
}

// module returns the kind of object that the statement defines with a body of
// its own: PROCEDURE, FUNCTION, TRIGGER or VIEW. Other servers also have CREATE
// OR REPLACE, CREATE CONSTRAINT TRIGGER, CREATE EVENT TRIGGER and CREATE
// DEFINER = user@host FUNCTION.
func (st *statement) module() string {
	i := st.main
	if w := st.word(i); w != "CREATE" && w != "ALTER" {
		return ""
	}
	i++
	if w := st.word(i + 1); st.word(i) == "OR" && (w == "ALTER" || w == "REPLACE") {
		i += 2
	}
	if w := st.word(i); st.word(i+1) == "TRIGGER" && (w == "CONSTRAINT" || w == "EVENT") {
		i++
	}
	for definer := st.word(i) == "DEFINER"; i < len(st.tokens); i++ {
		switch w := st.word(i); w {
		case "PROC":
			return "PROCEDURE"
		case "PROCEDURE", "FUNCTION", "TRIGGER", "VIEW":
			return w
		}
		if !definer {
			break
		}
	}
	return ""
}

// startsStatement reports whether the word at index i starts a new statement
// and does not belong to the current one.
func (st *statement) startsStatement(i int) bool {
	word, main, object := st.word(i), st.word(st.main), st.word(st.main+1)
	prev, next := st.word(i-1), st.word(i+1)

	switch main {
	case "GRANT", "DENY", "REVOKE":
		// Until TO or FROM the words are permissions: GRANT SELECT, DELETE ON t.
		if !st.grantee {
			st.grantee = word == "TO" || word == "FROM"
			return false
		}
	case "CREATE", "ALTER":
		// ... SECURITY POLICY p ADD BLOCK PREDICATE f(a) ON t AFTER INSERT
		if object == "SECURITY" && (prev == "AFTER" || prev == "BEFORE") {
			return false
		}
	}

	if st.wantsMore(i) || st.isName(i) {
		return false
	}
	switch word {
	case "SELECT":
		if main == "INSERT" && !st.source {
			st.source = true
			return false
		}
		switch prev {
		case "UNION", "EXCEPT", "INTERSECT", "FOR":
			return false
		}
		return prev != "ALL" || st.word(i-2) != "UNION"
	case "VALUES":
		st.source = true
		return false
	case "SET":
		if st.openParen(i+1) || next == "NULL" || next == "DEFAULT" {
			return false // SET (option = value), ON DELETE SET NULL
		}
		if st.clause || !st.hasSetClause() || main == "ALTER" && st.isVariable(i+1) {
			return true
		}
		st.clause = true
		return false
	case "DELETE", "UPDATE":
		if prev == "ON" && (next == "CASCADE" || next == "SET" || next == "NO" && st.word(i+2) == "ACTION") {
			return false // the action of a foreign key
		}
		return word == "DELETE" && !st.isCommitAction(i-1) ||
			word == "UPDATE" && prev != "FOR" && // a cursor
				!st.openParen(i+1) && // IF UPDATE(col) in a trigger
				(next != "POPULATION" || main != "ALTER") // of a full-text index
	case "INSERT":
		return prev != "BULK"
	case "MERGE":
		// ALTER PARTITION FUNCTION f() MERGE RANGE (1), ALTER TABLE t MERGE RANGE (1)
		if main == "ALTER" && !st.clause && (object == "PARTITION" || next == "RANGE" && st.openParen(i+2)) {
			st.clause = true
			return false
		}
		return next != "JOIN"
	case "FETCH":
		// OFFSET 5 ROWS FETCH NEXT 5 ROWS ONLY
		return prev != "ROW" && prev != "ROWS" && !st.isRowLimit(i)
	case "GRANT":
		return prev != "WITH" // WITH GRANT OPTION
	case "ROLLBACK":
		return prev != "WITH" // WITH ROLLBACK IMMEDIATE
	case "COMMIT":
		return !st.isCommitAction(i)
	case "LINENO":
		return st.is(i+1, lexer.TokNumber) // ORDER BY lineno
	case "USE":
		return next != "INDEX" && next != "KEY" // FROM t USE INDEX (i)
	case "IF":
		return !st.isExistsClause(i) && !st.isIfFunction(i)
	case "ALTER":
		return main != "ALTER" || !st.isAlterClause(i)
	case "DROP":
		return !st.isCommitAction(i-1) && (main != "ALTER" || !st.isDropClause(i))
	case "BULK":
		return prev != "INSERT" && prev != "WRITETEXT" && prev != "UPDATETEXT"
	case "REVERT":
		return prev != "NO" // EXECUTE AS CALLER WITH NO REVERT
	case "RECONFIGURE":
		return prev != "GOVERNOR" || main != "ALTER"
	case "ADD":
		return next == "SIGNATURE" || next == "COUNTER" || next == "SENSITIVITY"

	// These words are not reserved. A server wants a semicolon before the
	// statement, because the word can be a name: SELECT 1 throw. What follows
	// here cannot come after a name.
	case "THROW":
		return st.isValue(i + 1)
	case "ENABLE", "DISABLE": // but ALTER TABLE t DISABLE TRIGGER a, b
		return next == "TRIGGER" && (main != "ALTER" || st.word(st.skipNames(i+2)) == "ON")
	case "RECEIVE":
		return next == "TOP" && st.openParen(i+2) || st.isVariable(i+1) || st.word(i+2) == "FROM" && st.tokens[i+1].Val == "*"
	case "SEND":
		return next == "ON" && st.word(i+2) == "CONVERSATION" && (st.openParen(i+3) || st.isVariable(i+3))
	case "GET":
		return next == "CONVERSATION" && st.word(i+2) == "GROUP"
	case "END", "MOVE":
		return next == "CONVERSATION" && st.isValue(i+2)
	case "RENAME":
		if next != "OBJECT" {
			return false
		}
		i += 2
		for i < len(st.tokens) && strings.HasPrefix(st.tokens[i].Val, ":") {
			i++
		}
		return st.word(st.skipNames(i)) == "TO"
	case "COPY":
		return next == "INTO" && main != "SELECT"

	case "BACKUP", "BEGIN", "BREAK", "CHECKPOINT", "CLOSE", "CONTINUE",
		"CREATE", "DBCC", "DEALLOCATE", "DECLARE", "DENY", "DUMP", "EXEC",
		"EXECUTE", "GOTO", "KILL", "LOAD", "OPEN", "PRINT", "RAISERROR", "READTEXT", "RESTORE",
		"RETURN", "REVOKE", "SAVE", "SETUSER", "SHUTDOWN", "TRUNCATE",
		"UPDATETEXT", "WAITFOR", "WHILE", "WRITETEXT":
		return true
	}
	return false
}

// The reversibility check also gives this package the SQL of other servers. The
// functions from here to isExistsClause recognize their clauses, and names such
// as open that are reserved words only in T-SQL. T-SQL rejects these words in
// that place, so no T-SQL statement is overlooked.

// wantsMore reports whether the tokens before index i cannot end a statement:
// SELECT open, UPDATE t SET a = IF(b, 1, 2), JOIN backup, CREATE INDEX load.
// T-SQL reserves the words listed here and in isName. Any other word could be
// the name at the end of a statement: SELECT a FROM partition OPEN c.
func (st *statement) wantsMore(i int) bool {
	prev, main, object := st.tokens[i-1], st.word(st.main), st.word(st.main+1)
	switch prev.Kind {
	case lexer.TokComma, lexer.TokDot:
		return true
	case lexer.TokOther:
		return strings.Contains("+-/%&|^~<>=", prev.Val) || prev.Val == "*" && st.isProduct(i-1) ||
			prev.Val == ":" && i > 1 && st.tokens[i-2].Val == ":" // a::open, but a label ends with one :
	}
	switch prev.Upper {
	case "SELECT", "DISTINCT", "FROM", "INTO", "AND", "OR", "NOT", "BY", "HAVING", "WHEN", "SET", "AS", "IN", "IS",
		"LIKE", "BETWEEN", "COLLATE", "EXISTS", "OVER", "OF", "TO", "ADD", "ALTER", "REFERENCES", "COLUMN",
		"CONSTRAINT", "DECLARE", "FUNCTION", "GROUP", "PROCEDURE", "SCHEMA", "TABLE", "TRIGGER", "VIEW":
		return true
	case "INDEX":
		return main != "UPDATE" // UPDATE STATISTICS t WITH INDEX
	case "JOIN", "WHERE":
		return main != "ALTER" // AVAILABILITY GROUP g JOIN, SERVER AUDIT a REMOVE WHERE
	case "ON":
		switch main { // but SET NOCOUNT ON
		case "SELECT", "DELETE", "INSERT", "DROP":
			return true
		case "UPDATE":
			return object != "STATISTICS" // ... WITH PERSIST_SAMPLE_PERCENT = ON
		}
		return object == "INDEX" || object == "UNIQUE" || object == "POLICY" // CREATE INDEX i ON backup
	case "DELETE", "INSERT", "UPDATE":
		return i-1 == st.main // FOR UPDATE ends a cursor
	}
	return i == st.main+2 && (main == "CREATE" || main == "ALTER" || main == "DROP") // CREATE ROLE backup
}

// isName reports whether the token after index i cannot follow a word that
// starts a statement: t.open = 1, FROM t open WHERE, CREATE INDEX i ON load (a).
func (st *statement) isName(i int) bool {
	word, next := st.word(i), lexer.Token{}
	if i+1 < len(st.tokens) {
		next = st.tokens[i+1]
	}
	switch next.Kind {
	case lexer.TokComma, lexer.TokRParen:
		return true
	case lexer.TokOther:
		return strings.Contains("/%&|^<>=!", next.Val) || next.Val == "*" && word != "SELECT" && word != "RECEIVE"
	}
	if word == "GRANT" || word == "DENY" || word == "REVOKE" {
		return i+1 == len(st.tokens) // any word can be a permission
	}
	switch next.Upper {
	case "WHERE", "JOIN", "INNER", "CROSS", "GROUP", "ORDER", "HAVING", "UNION", "EXCEPT", "INTERSECT", "IS", "IN", "LIKE",
		"BETWEEN", "AND", "OR", "TO":
		return true
	case "LEFT", "RIGHT", "FULL":
		return !st.openParen(i + 2)
	case "FROM":
		return word != "DELETE" && word != "FETCH" && word != "SELECT"
	case "ON":
		return word != "SEND"
	case "AS":
		return word != "EXEC" && word != "EXECUTE"
	}
	switch word {
	case "BACKUP", "CLOSE", "CREATE", "DBCC", "DEALLOCATE", "DECLARE", "DUMP", "GOTO", "KILL", "LOAD", "OPEN",
		"RESTORE", "SAVE", "TRUNCATE":
		return i+1 == len(st.tokens) || next.Kind == lexer.TokLParen || next.Kind == lexer.TokDot
	case "READTEXT", "UPDATETEXT", "WRITETEXT":
		return i+1 == len(st.tokens) || next.Kind == lexer.TokLParen // READTEXT .t.c is a statement
	case "EXEC", "EXECUTE", "PRINT", "RAISERROR", "WAITFOR", "WHILE":
		return i+1 == len(st.tokens)
	}
	return false
}

// isProduct reports whether the * at index i multiplies. It can also be the
// select list: SELECT *, SELECT TOP (5) * and SELECT TOP 5 WITH TIES *.
func (st *statement) isProduct(i int) bool {
	i--
	switch {
	case st.is(i, lexer.TokNumber), st.is(i, lexer.TokQuotedIdent):
	case st.is(i, lexer.TokRParen):
		for depth := 1; depth > 0 && i > 0; {
			i--
			if st.is(i, lexer.TokRParen) {
				depth++
			} else if st.openParen(i) {
				depth--
			}
		}
	case st.is(i, lexer.TokIdent):
		switch st.word(i) {
		case "SELECT", "ALL", "DISTINCT", "PERCENT", "RECEIVE", "OUTPUT":
			return false
		}
	default:
		return false
	}
	return st.word(i-1) != "TOP" && st.word(i-1) != "WITH"
}

// isRowLimit reports whether the FETCH at index i limits the rows of a SELECT:
// FETCH FIRST ROW ONLY, FETCH NEXT 5 ROWS ONLY. A cursor name follows in the
// T-SQL statement.
func (st *statement) isRowLimit(i int) bool {
	if w := st.word(i + 1); w != "FIRST" && w != "NEXT" || i+2 >= len(st.tokens) {
		return false
	}
	i += 2
	if !st.tokens[i].IsIdent() && !st.openParen(i) {
		return true
	}
	for depth := 0; st.openParen(i) || depth > 0 && i < len(st.tokens); i++ { // FETCH FIRST (5) ROWS ONLY
		if st.openParen(i) {
			depth++
		} else if st.is(i, lexer.TokRParen) {
			depth--
		}
	}
	return st.word(i) == "ROW" || st.word(i) == "ROWS"
}

// isCommitAction reports whether the COMMIT at index i says what happens to a
// temporary table: CREATE TEMP TABLE t (a int) ON COMMIT DELETE ROWS. COMMIT is
// a statement after an option: SET NOCOUNT ON COMMIT.
func (st *statement) isCommitAction(i int) bool {
	if st.word(i) != "COMMIT" || st.word(i-1) != "ON" || st.word(st.main) != "CREATE" {
		return false
	}
	switch st.word(st.main + 1) {
	case "TABLE", "TEMP", "TEMPORARY", "GLOBAL", "LOCAL":
		return true
	}
	return false
}

// isExistsClause reports whether the IF at index i belongs to the statement:
// DROP TABLE IF EXISTS t, CREATE TABLE IF NOT EXISTS t. The T-SQL statement has
// a subquery there: IF EXISTS (SELECT ...).
func (st *statement) isExistsClause(i int) bool {
	i++
	if st.word(i) == "NOT" {
		i++
	}
	return st.word(i) == "EXISTS" && !st.openParen(i+1)
}

// isIfFunction reports whether the IF at index i is the function of MySQL, as in
// a DIV IF(b, 1, 2). A condition in T-SQL has a comma only inside further
// parentheses or in a subquery: IF (SELECT COUNT(*) FROM a, b) > 0.
func (st *statement) isIfFunction(i int) bool {
	if !st.openParen(i+1) || st.word(i+2) == "SELECT" {
		return false
	}
	depth := 0
	for i++; i < len(st.tokens); i++ {
		switch st.tokens[i].Kind {
		case lexer.TokLParen:
			depth++
		case lexer.TokRParen:
			depth--
		case lexer.TokComma:
			if depth == 1 {
				return true
			}
		}
		if depth == 0 {
			return false
		}
	}
	return false
}

// hasSetClause reports whether the statement can have a SET of its own.
func (st *statement) hasSetClause() bool {
	object := st.word(st.main + 1)
	switch st.word(st.main) {
	case "UPDATE":
		return object != "STATISTICS"
	case "ALTER":
		return object == "DATABASE" || object == "EXTERNAL" || object == "FULLTEXT" || object == "SERVER"
	}
	return false
}

// isColumnKey reports whether COLUMN ENCRYPTION KEY or COLUMN MASTER KEY stands
// at index i, and not a column.
func (st *statement) isColumnKey(i int) bool {
	kind := st.word(i + 1)
	return st.word(i) == "COLUMN" && (kind == "ENCRYPTION" || kind == "MASTER") && st.word(i+2) == "KEY"
}

// isAlterClause reports whether the ALTER at index i belongs to the ALTER
// before it: ALTER TABLE t ALTER COLUMN c int.
func (st *statement) isAlterClause(i int) bool {
	object := st.word(st.main + 1)
	switch st.word(i + 1) {
	case "COLUMN":
		return !st.isColumnKey(i + 1)
	case "INDEX": // ALTER INDEX i ON t is a statement
		return object == "TABLE" && st.word(st.skipNames(i+2)) != "ON"
	case "FILTER", "BLOCK":
		return object == "SECURITY"
	}
	return false
}

// isDropClause reports whether the DROP at index i belongs to the ALTER before
// it: ALTER TABLE t DROP COLUMN c.
func (st *statement) isDropClause(i int) bool {
	object, after := st.word(st.main+1), st.word(i+2)
	switch st.word(i + 1) {
	case "COLUMN":
		return !st.isColumnKey(i + 1)
	case "INDEX": // DROP INDEX i ON t and DROP INDEX t.i are statements
		i += 2
		if after == "IF" {
			i += 2
		}
		return object == "TABLE" && !st.is(i+1, lexer.TokDot) && st.word(st.skipNames(i)) != "ON"
	case "CREDENTIAL":
		return object == "LOGIN" || object == "SERVER"
	case "EVENT":
		return after != "SESSION" && after != "NOTIFICATION"
	case "AGGREGATE", "APPLICATION", "ASSEMBLY", "ASYMMETRIC", "AVAILABILITY", "BROKER", "CERTIFICATE",
		"CONTRACT", "COUNTER", "CRYPTOGRAPHIC", "DATABASE", "DEFAULT", "ENDPOINT", "EXTERNAL", "FULLTEXT",
		"FUNCTION", "LOGIN", "MASTER", "MESSAGE", "PARTITION", "PROC", "PROCEDURE", "QUEUE", "REMOTE",
		"RESOURCE", "ROLE", "ROUTE", "RULE", "SCHEMA", "SEARCH", "SECURITY", "SENSITIVITY", "SEQUENCE",
		"SERVER", "SERVICE", "SIGNATURE", "STATISTICS", "SYMMETRIC", "SYNONYM", "TABLE", "TRIGGER", "TYPE",
		"USER", "VIEW", "WORKLOAD", "XML":
		return false
	}
	return true
}

// callsProcedure reports whether the statement is a procedure call without
// EXEC. SQL Server allows it at the start of a batch: sp_rename 'a', 'b'.
func callsProcedure(stmt []lexer.Token) bool {
	st := statement{tokens: stmt}
	if !stmt[0].IsIdent() || len(stmt) > 1 && strings.HasPrefix(stmt[1].Val, ":") { // a label
		return false
	}
	switch st.word(0) {
	case "ADD", "BACKUP", "BREAK", "BULK", "CHECKPOINT", "CLOSE", "CONTINUE", "COPY", "DBCC", "DEALLOCATE",
		"DISABLE", "ELSE", "ENABLE", "END", "EXPLAIN", "FETCH", "GET", "GOTO", "IF", "KILL", "LINENO", "MOVE",
		"OPEN", "PRINT", "RAISERROR", "READTEXT", "RECEIVE", "RECONFIGURE", "RENAME", "RESTORE", "RETURN",
		"REVERT", "SEND", "SETUSER", "SHUTDOWN", "THROW", "UPDATETEXT", "WAITFOR", "WHILE", "WRITETEXT":
		return false
	}
	return true
}

// skipContext removes the items of a leading WITH that are not CTEs:
// XMLNAMESPACES ('uri' AS x, DEFAULT 'uri') and CHANGE_TRACKING_CONTEXT (0x01).
// The result starts with the main statement, or with WITH when CTEs follow. An
// item in any other form stays, and Classify rejects the clause as malformed.
func skipContext(tokens []lexer.Token) []lexer.Token {
	if !tokens[0].IsKeyword("WITH") {
		return tokens
	}
	st := statement{tokens: tokens}
	i := 1
	for end := st.contextItem(i); end > 0; end = st.contextItem(i) {
		if !st.is(end, lexer.TokComma) {
			if end == len(tokens) {
				return tokens
			}
			return tokens[end:]
		}
		i = end + 1
	}
	if i == 1 {
		return tokens
	}
	return append([]lexer.Token{tokens[0]}, tokens[i:]...)
}

// contextItem returns the index after the item at index i, or 0 if there is
// none.
func (st *statement) contextItem(i int) int {
	name := st.word(i)
	i++
	if !st.openParen(i) {
		return 0
	}
	switch name {
	case "CHANGE_TRACKING_CONTEXT":
		if st.isValue(i+1) && st.is(i+2, lexer.TokRParen) {
			return i + 3
		}
	case "XMLNAMESPACES":
		for {
			i++
			byDefault := st.word(i) == "DEFAULT"
			if byDefault {
				i++
			}
			if st.word(i) == "N" { // N'uri'
				i++
			}
			if !st.is(i, lexer.TokString) {
				return 0
			}
			i++
			if !byDefault {
				if st.word(i) != "AS" || i+1 >= len(st.tokens) || !st.tokens[i+1].IsIdent() {
					return 0
				}
				i += 2
			}
			if st.is(i, lexer.TokRParen) {
				return i + 1
			}
			if !st.is(i, lexer.TokComma) {
				return 0
			}
		}
	}
	return 0
}
