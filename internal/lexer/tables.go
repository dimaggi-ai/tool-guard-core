package lexer

import (
	"slices"
	"strings"
)

// TableRules are the rules of a dialect for finding the tables of a statement.
type TableRules struct {
	// RecursiveCTEs lets a CTE refer to itself without the word RECURSIVE.
	RecursiveCTEs bool
	// ForwardCTEs lets a recursive CTE refer to a later one in its list.
	ForwardCTEs bool
	// CTETargets lets a write name a CTE. Elsewhere the write goes to the real
	// table, even if a CTE has the same name.
	CTETargets bool
	// FoldCTEs makes the names of CTEs and aliases case-insensitive, and
	// FoldUnquotedCTEs only the unquoted ones. Without either a name has to be
	// spelled the same, because the server or the database decides.
	FoldCTEs         bool
	FoldUnquotedCTEs bool
	// InTables lets IN name a table: a IN t.
	InTables bool
	// BareTargets makes INTO and FROM optional: INSERT t, DELETE t. The target
	// of DELETE and UPDATE can then be an alias: DELETE u FROM users u.
	BareTargets bool
	// MultiTable lets UPDATE and DELETE name several tables:
	// UPDATE a, b JOIN c SET ..., DELETE a, b FROM ...
	MultiTable bool
	// TableHints allows hints after a table without WITH: FROM t (NOLOCK).
	TableHints bool
	// Modifiers holds the words that can stand before a table name.
	Modifiers []string
	// Reserved holds the words that cannot be a name, out of those that matter
	// here and that not every dialect reserves.
	Reserved []string
}

// Dialect presets.
var (
	PostgresTables = TableRules{
		ForwardCTEs:      true,
		FoldUnquotedCTEs: true,
		Modifiers:        []string{"ONLY", "LATERAL"},
		Reserved:         []string{"RETURNING", "WITH"},
	}
	MySQLTables = TableRules{
		BareTargets: true,
		MultiTable:  true,
		Modifiers:   []string{"LATERAL", "LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED", "IGNORE"},
		Reserved:    []string{"DELETE", "INSERT", "REPLACE", "UPDATE", "VALUES", "WITH"},
	}
	SQLiteTables = TableRules{
		RecursiveCTEs: true,
		ForwardCTEs:   true,
		FoldCTEs:      true,
		InTables:      true,
		Reserved:      []string{"DELETE", "INSERT", "UPDATE", "VALUES"},
	}
	MSSQLTables = TableRules{
		RecursiveCTEs: true,
		CTETargets:    true,
		BareTargets:   true,
		TableHints:    true,
		Modifiers:     []string{"BULK", "OVER", "STATISTICS"},
		Reserved:      []string{"DELETE", "INSERT", "MERGE", "UPDATE", "VALUES", "WITH"},
	}
	// GenericTables goes with GenericOptions. Where the dialects differ, it
	// takes the rule that gives more tables.
	GenericTables = TableRules{
		InTables:    true,
		BareTargets: true,
		MultiTable:  true,
		TableHints:  true,
		Modifiers:   []string{"ONLY", "LATERAL", "LOW_PRIORITY", "HIGH_PRIORITY", "DELAYED"},
		Reserved:    []string{"DELETE", "INSERT", "UPDATE", "VALUES"},
	}
)

// CollectTables returns the tables that the statements name, as "table" or
// "schema.table" in lower case, each one once. A name that refers to a CTE is
// left out, but only where that CTE is visible: in PostgreSQL the first use in
// `WITH users AS (SELECT * FROM users) SELECT * FROM users` reads the table.
func CollectTables(stmts [][]Token, rules TableRules) []string {
	w := tableWalker{rules: &rules, seen: map[string]struct{}{}}
	for _, stmt := range stmts {
		w.statement(stmt)
	}
	return w.out
}

// tableUse says what a name stands for.
type tableUse uint8

const (
	useNone    tableUse = iota
	useRead             // a table, a CTE or a table function: FROM t
	useObject           // a table and no CTE: SELECT ... INTO t, DROP TABLE t
	useTarget           // the target of INSERT or MERGE
	useAliased          // the target of DELETE or UPDATE
)

// tableFrame is the state between two matching parentheses or brackets, or of
// the whole statement.
type tableFrame struct {
	next    tableUse // what the next token names
	list    tableUse // what a token after a comma names
	using   bool     // USING names a table
	update  bool     // between UPDATE and its SET
	on      bool     // ON names the table of an index or trigger
	query   bool     // a SELECT was seen
	args    bool     // the arguments of a function with a FROM: TRIM(a FROM b)
	predict bool     // the arguments of PREDICT(MODEL = @m, DATA = t)
	moves   bool     // ALTER TABLE t SWITCH ... TO names a table
	bracket bool

	ctes    []string // the CTEs whose scope ends with this frame
	targets []int    // indexes of write targets that can still be aliases
	aliases []string // collected when targets is not empty
}

type tableWalker struct {
	rules *TableRules
	seen  map[string]struct{}
	out   []string

	// The statement being read.
	tokens []Token
	closes []int
	main   int // index of the keyword that names the statement
	frames []tableFrame
	ctes   map[string]int   // number of visible CTEs with a name
	starts map[int][]string // names of the CTEs whose scope starts at a token
}

func (w *tableWalker) statement(tokens []Token) {
	w.tokens = tokens
	w.closes = matchParens(tokens)
	w.main, _ = MainKeyword(tokens)
	w.frames = append(w.frames[:0], tableFrame{})
	w.ctes = map[string]int{}
	w.starts = map[int][]string{}
	for i := 0; i < len(tokens); {
		i = w.step(i)
	}
	for len(w.frames) > 0 {
		w.pop()
	}
}

func (w *tableWalker) top() *tableFrame { return &w.frames[len(w.frames)-1] }

// word returns the unquoted word at index i in upper case, or "".
func (w *tableWalker) word(i int) string {
	if i < 0 || i >= len(w.tokens) {
		return ""
	}
	return w.tokens[i].Upper
}

func (w *tableWalker) is(i int, kind TokenKind) bool {
	return i >= 0 && i < len(w.tokens) && w.tokens[i].Kind == kind
}

func (w *tableWalker) isSymbol(i int, text string) bool {
	return w.is(i, TokOther) && w.tokens[i].Val == text
}

func (w *tableWalker) isIdent(i int) bool {
	return i >= 0 && i < len(w.tokens) && w.tokens[i].IsIdent()
}

func (w *tableWalker) reserved(word string) bool { return slices.Contains(w.rules.Reserved, word) }

// step reads the token at index i, or a whole table name, and returns the
// index of the next token to read.
func (w *tableWalker) step(i int) int {
	f, t := w.top(), &w.tokens[i]
	switch {
	case t.Kind == TokLParen:
		w.show(i)
		inner := tableFrame{next: f.next, list: f.next}
		switch w.word(i - 1) {
		case "EXTRACT", "TRIM", "SUBSTRING", "SUBSTR", "MID", "OVERLAY":
			inner.args = true
		case "PREDICT":
			inner.predict = w.rules.TableHints
		case "TOP": // DELETE TOP (SELECT ...) FROM t: the target comes later
			if w.rules.TableHints {
				inner.next, inner.list = useNone, useNone
				w.frames = append(w.frames, inner)
				return i + 1
			}
		}
		f.next = useNone
		w.frames = append(w.frames, inner)
	case t.Kind == TokRParen:
		for w.top().bracket {
			w.pop()
		}
		if len(w.frames) > 1 {
			w.pop()
		}
		w.show(i)
		w.alias(i + 1)
	case w.isSymbol(i, "["):
		f.next = useNone
		w.frames = append(w.frames, tableFrame{bracket: true})
	case w.isSymbol(i, "]") && f.bracket:
		w.pop()
	case t.Kind == TokComma:
		f.next = f.list
	case f.next != useNone && (t.IsIdent() || t.Kind == TokDot):
		return w.table(i)
	case f.next != useNone && t.Val == "{" && w.isIdent(i+1): // {oj a LEFT JOIN b ON ...}
		return i + 2
	case f.next == useRead && w.isSymbol(i, "=") && (w.word(i-1) == "TABLE" || f.predict): // TABLE = t
	case t.Kind == TokIdent && !w.is(i-1, TokDot):
		w.keyword(i)
	default:
		f.next = useNone
	}
	return i + 1
}

// pop ends the current frame.
func (w *tableWalker) pop() {
	f := w.top()
	for _, i := range f.targets {
		if !slices.Contains(f.aliases, w.spelling(i)) {
			w.add(w.tokens[i].IdentLower())
		}
	}
	for _, name := range f.ctes {
		w.ctes[name]--
	}
	w.frames = w.frames[:len(w.frames)-1]
}

// show starts the scope of the CTEs that become visible at index i.
func (w *tableWalker) show(i int) {
	names := w.starts[i]
	f := w.top()
	f.ctes = append(f.ctes, names...)
	for _, name := range names {
		w.ctes[name]++
	}
}

// spelling returns the name at index i in a form that is the same for all
// spellings that the server takes for one CTE or alias.
func (w *tableWalker) spelling(i int) string {
	t := w.tokens[i]
	if w.rules.FoldCTEs || w.rules.FoldUnquotedCTEs && !t.IsQuoted() {
		return lowerASCII(t.Val)
	}
	return t.Val
}

func (w *tableWalker) add(name string) {
	if _, dup := w.seen[name]; !dup {
		w.seen[name] = struct{}{}
		w.out = append(w.out, name)
	}
}

// table reads the name at index i where one is expected.
func (w *tableWalker) table(i int) int {
	if n := w.modifier(i); n > 0 {
		return i + n
	}
	if w.isKeywordHere(i) {
		w.keyword(i)
		return i + 1
	}
	f := w.top()
	use := f.next
	f.next = useNone
	name, end := w.name(i)
	colons := 0
	for w.isSymbol(end+colons, "::") || w.isSymbol(end+colons, ":") {
		colons++
	}
	switch {
	case name == "":
		return end
	case colons > 0: // GRANT SELECT ON OBJECT::t, ON SCHEMA::s
		if name == "object" {
			f.next = use
		}
		return end + colons
	case use == useRead && w.is(end, TokLParen) && !w.isHint(end+1):
		return end // a function: FROM dblink(...)
	case w.word(i) == "OUTFILE" || w.word(i) == "DUMPFILE":
		if w.is(end, TokString) || w.is(end, TokDoubleQuoted) {
			return end // SELECT ... INTO OUTFILE '/tmp/x'
		}
	}

	single := end == i+1 // one part and no dot
	visible := single && w.ctes[w.spelling(i)] > 0
	switch {
	case visible && (use == useRead || use != useObject && w.rules.CTETargets):
	case use == useAliased && w.rules.BareTargets && single:
		f.targets = append(f.targets, i)
	default:
		w.add(name)
	}
	if use == useRead {
		w.alias(end)
	}
	return end
}

// name reads a dotted name. MySQL and T-SQL accept a dot in front of it, and
// T-SQL an empty part between two dots (master..sysobjects).
func (w *tableWalker) name(i int) (string, int) {
	for w.is(i, TokDot) {
		i++
	}
	if !w.isIdent(i) {
		return "", i
	}
	name := w.tokens[i].IdentLower()
	for i++; w.is(i, TokDot); {
		dots := 1
		for w.is(i+dots, TokDot) {
			dots++
		}
		if !w.isIdent(i + dots) {
			break
		}
		name += strings.Repeat(".", dots) + w.tokens[i+dots].IdentLower()
		i += dots + 1
	}
	return name, i
}

// alias notes the alias at index i if a write target can refer to it.
func (w *tableWalker) alias(i int) {
	f := w.top()
	if f.list != useRead || len(f.targets) == 0 {
		return
	}
	if w.word(i) == "AS" {
		i++
	}
	if w.isIdent(i) && !isClauseBoundary(w.tokens[i]) {
		f.aliases = append(f.aliases, w.spelling(i))
	}
}

// modifier returns the number of tokens to skip if the word at index i stands
// before a table name and is not the name.
func (w *tableWalker) modifier(i int) int {
	next := w.word(i + 1)
	switch word := w.word(i); word {
	case "":
	case "IF":
		if next == "EXISTS" {
			return 2
		}
		if next == "NOT" && w.word(i+2) == "EXISTS" {
			return 3
		}
	case "OR":
		if isConflictAction(next) { // UPDATE OR IGNORE t
			return 2
		}
	case "TOP": // DELETE TOP (5) PERCENT FROM t
		if w.rules.TableHints && w.is(i+1, TokLParen) {
			return 1
		}
	case "PERCENT":
		if w.rules.TableHints && w.is(i-1, TokRParen) {
			return 1
		}
	case "QUICK": // DELETE LOW_PRIORITY QUICK FROM t
		if w.rules.MultiTable && (w.word(i-1) == "DELETE" || w.word(i-1) == "LOW_PRIORITY") {
			return 1
		}
	case "CONCURRENTLY": // DROP INDEX CONCURRENTLY, REFRESH MATERIALIZED VIEW CONCURRENTLY
		if w.top().next == useObject && w.isIdent(i+1) {
			return 1
		}
	case "TEMP", "TEMPORARY", "UNLOGGED", "LOCAL", "GLOBAL": // SELECT ... INTO TEMP t
		if w.word(i-1) == "INTO" && w.isIdent(i+1) && next != "FROM" && !isClauseBoundary(w.tokens[i+1]) {
			return 1
		}
	default:
		if slices.Contains(w.rules.Modifiers, word) && (w.isIdent(i+1) || w.is(i+1, TokLParen)) {
			return 1
		}
	}
	return 0
}

// isConflictAction reports whether word can follow OR in INSERT OR IGNORE.
func isConflictAction(word string) bool {
	switch word {
	case "ABORT", "FAIL", "IGNORE", "REPLACE", "ROLLBACK":
		return true
	}
	return false
}

// isKeywordHere reports whether the word at index i is no table name although
// one is expected.
func (w *tableWalker) isKeywordHere(i int) bool {
	next := w.word(i + 1)
	switch word := w.word(i); word {
	case "":
		return false
	case "AS", "FROM", "GROUP", "HAVING", "INTO", "JOIN", "ON", "ORDER", "SELECT", "TABLE", "UNION", "WHERE":
		return true
	case "TABLES": // LOCK TABLES a, CREATE PUBLICATION p FOR TABLE a, TABLES IN SCHEMA s
		return w.word(i-1) == "LOCK" || next == "IN"
	case "ROWS":
		return next == "FROM" && w.is(i+2, TokLParen) // ROWS FROM (f(), g())
	case "VALUES":
		return w.reserved(word) || w.is(i+1, TokLParen)
	case "WITH":
		return w.reserved(word) || len(cteList(w.tokens, w.closes, i)) > 0
	default:
		return w.reserved(word)
	}
}

// isHint reports whether the word at index i is a T-SQL table hint.
func (w *tableWalker) isHint(i int) bool {
	if !w.rules.TableHints {
		return false
	}
	switch w.word(i) {
	case "FASTFIRSTROW", "FORCESCAN", "FORCESEEK", "HOLDLOCK", "INDEX", "NOEXPAND", "NOLOCK", "NOWAIT",
		"PAGLOCK", "READCOMMITTED", "READCOMMITTEDLOCK", "READPAST", "READUNCOMMITTED", "REPEATABLEREAD",
		"ROWLOCK", "SERIALIZABLE", "SNAPSHOT", "TABLOCK", "TABLOCKX", "UPDLOCK", "XLOCK":
		return true
	}
	return false
}

// keyword changes the state for the unquoted word at index i.
func (w *tableWalker) keyword(i int) {
	f := w.top()
	word, prev, next, main := w.word(i), w.word(i-1), w.word(i+1), w.word(w.main)
	use := f.next
	f.next = useNone
	if f.list != useNone && w.endsList(i) {
		f.list = useNone
	}
	ddl := len(w.frames) == 1 && !f.query

	switch word {
	case "SELECT":
		if !isPermissionStatement(main) {
			f.query, f.args, f.list = true, false, useNone
		}
	case "VALUES":
		if use != useNone { // FROM (VALUES (1), (2))
			f.list = useNone
		}
	case "WITH":
		w.with(i)

	case "FROM":
		switch {
		case f.args, // TRIM(a FROM b)
			f.list == useRead && w.follows(i, "FOR", "SYSTEM_TIME"), // FOR SYSTEM_TIME FROM a TO b
			w.follows(i, "IS", "DISTINCT"), w.follows(i, "IS", "NOT", "DISTINCT"),
			ddl && w.follows(i, "FOR", "VALUES"): // PARTITION OF t FOR VALUES FROM (minvalue) TO (1)
		case ddl && (main == "COPY" || main == "REVOKE"):
			f.list = useNone
		case use == useAliased:
			f.next, f.list, f.using = use, useNone, true
			if w.rules.MultiTable {
				f.list = use
			}
		default:
			f.next, f.list = useRead, useRead
		}
	case "USING":
		if f.using {
			f.next, f.using = useRead, false
			if main != "MERGE" { // MERGE has one source and no list
				f.list = useRead
			}
		}
	case "JOIN":
		if !w.isIndexHintFor(i) {
			f.next = useRead
		}
	case "IN":
		if w.rules.InTables && w.isIdent(i+1) {
			f.next = useRead
		}
	case "STRAIGHT_JOIN":
		if f.list != useNone {
			f.next = useRead
		}
	case "APPLY":
		if prev == "CROSS" || prev == "OUTER" {
			f.next = useRead
		}

	case "INSERT", "REPLACE", "DELETE", "UPDATE", "MERGE":
		w.write(i)
	case "INTO":
		f.next, f.list = useObject, useNone
		if use == useTarget {
			f.next = useTarget
		}

	case "TABLE":
		f.next = useObject
		switch prev {
		case "", "ALL", "AS", "EXCEPT", "EXPLAIN", "INTERSECT", "UNION":
			f.next = useRead // the query TABLE t
		}
		if ddl && (isTableListStatement(main) || w.isPublication()) {
			f.next, f.list = useObject, useObject
		}
		if w.is(i+1, TokLParen) { // RETURNS TABLE (a int)
			f.next = useNone
		}
		if w.isSymbol(i+1, "=") { // VECTOR_SEARCH(TABLE = t, ...)
			f.next = useRead
		}
	case "DATA":
		if f.predict && w.isSymbol(i+1, "=") {
			f.next = useRead
		}
	case "SWITCH":
		f.moves = ddl && w.rules.TableHints && main == "ALTER"
	case "TABLES":
		if ddl && isTableListStatement(main) && main != "GRANT" && main != "REVOKE" {
			f.next, f.list = useObject, useObject
		}
		if w.isPublication() { // FOR TABLES IN SCHEMA a, b
			f.list = useNone
		}
	case "VIEW":
		if ddl {
			switch main {
			case "ALTER", "CREATE", "REFRESH":
				f.next = useObject
			case "DROP":
				f.next, f.list = useObject, useObject
			}
		}
	case "TRUNCATE":
		if i != w.main && next == "PARTITION" {
			return // ALTER TABLE t TRUNCATE PARTITION p
		}
		if w.isIdent(i+1) && next != "FROM" && next != "ON" {
			f.next, f.list = useObject, useObject
		}
	case "LOCK":
		if i == w.main {
			f.next, f.list = useObject, useObject
		}
	case "COPY":
		if w.isIdent(i+1) && next != "FROM" {
			f.next = useObject
		}
	case "RULE": // DROP RULE r ON t
		f.on = f.on || ddl && i == w.main+1 && (main == "ALTER" || main == "DROP")
	case "INDEX", "POLICY", "TRIGGER":
		if ddl && prev != "EVENT" && (main == "CREATE" || main == "DROP" || i == w.main+1 &&
			(main == "ALTER" || main == "DISABLE" || main == "ENABLE")) {
			f.on = true
		}
	case "ON":
		w.on(i)
	case "TO":
		switch {
		case main == "GRANT":
			f.list = useNone
		case main == "CREATE" && w.word(i-2) == "ON" && isRuleEvent(prev):
			f.next = useObject // CREATE RULE r AS ON INSERT TO t
		case w.word(w.main+1) != "TABLE":
		case main == "RENAME", prev == "RENAME", f.moves:
			f.next, f.moves = useObject, false
		}
	case "REFERENCES", "INHERITS", "INHERIT":
		if next == "NOT" {
			return // CHECK (a > 1) NO INHERIT NOT VALID
		}
		if main == "CREATE" || main == "ALTER" {
			f.next = useObject
		}
	case "LIKE": // CREATE TABLE a LIKE b, CREATE TABLE a (LIKE b)
		if main == "CREATE" && (ddl || len(w.frames) == 2 && (w.is(i-1, TokLParen) || w.is(i-1, TokComma))) {
			f.next = useObject
		}
	case "OF":
		if prev == "PARTITION" {
			f.next = useObject
		}
	case "PARTITION":
		if prev == "ATTACH" || prev == "DETACH" {
			f.next = useObject
		}
	}
}

// follows reports whether the given words stand directly before index i. The
// first one can be the name of a column when a dot is before it: x.for.
func (w *tableWalker) follows(i int, words ...string) bool {
	start := i - len(words)
	for n, word := range words {
		if w.word(start+n) != word {
			return false
		}
	}
	return !w.is(start-1, TokDot)
}

// isIndexHintFor reports whether the word at index i belongs to a MySQL index
// hint: USE INDEX FOR JOIN (i).
func (w *tableWalker) isIndexHintFor(i int) bool {
	if w.word(i-1) != "FOR" || w.word(i-2) != "INDEX" && w.word(i-2) != "KEY" {
		return false
	}
	switch w.word(i - 3) {
	case "FORCE", "IGNORE", "USE":
		return true
	}
	return false
}

// isPublication reports whether the statement is CREATE, ALTER or DROP
// PUBLICATION.
func (w *tableWalker) isPublication() bool { return w.word(w.main+1) == "PUBLICATION" }

// isRuleEvent reports whether word can stand between ON and TO in CREATE RULE.
func isRuleEvent(word string) bool {
	switch word {
	case "DELETE", "INSERT", "SELECT", "UPDATE":
		return true
	}
	return false
}

// isTableListStatement reports whether TABLE starts a list of tables in the
// statement that main names.
func isTableListStatement(main string) bool {
	switch main {
	case "ANALYZE", "CHECK", "CHECKSUM", "DROP", "FLUSH", "GRANT", "LOCK", "OPTIMIZE", "RENAME", "REPAIR",
		"REVOKE", "TRUNCATE":
		return true
	}
	return false
}

// isPermissionStatement reports whether words such as SELECT and DELETE are
// permissions in the statement that main names.
func isPermissionStatement(main string) bool {
	return main == "GRANT" || main == "REVOKE" || main == "DENY"
}

// write handles a word that can start a write, and leaves its other uses out.
func (w *tableWalker) write(i int) {
	f, word := w.top(), w.word(i)
	if f.query && !w.reserved(word) {
		return // an alias: SELECT a delete FROM t
	}
	main := w.word(w.main)
	if isPermissionStatement(main) || word == "MERGE" && main == "ALTER" { // ALTER TABLE t MERGE RANGE (1)
		return
	}
	switch w.word(i - 1) {
	case "FOR", "KEY", "OF", "ON", "OR":
		return // FOR UPDATE, ON DELETE CASCADE, CREATE OR REPLACE
	case "THEN":
		if !w.rules.MultiTable {
			return // MERGE ... WHEN MATCHED THEN DELETE
		}
	case "COMMIT":
		if main == "CREATE" && w.word(i-2) == "ON" {
			return // CREATE TEMP TABLE t (a int) ON COMMIT DELETE ROWS
		}
	}
	switch w.word(i + 1) {
	case "JOIN", "OF", "ON", "SET":
		return // INNER MERGE JOIN, AFTER INSERT OR UPDATE ON t, DO UPDATE SET
	case "AS", "NOT":
		return // AFTER INSERT AS, AFTER INSERT NOT FOR REPLICATION AS
	case "WITH":
		if w.reserved("WITH") {
			return // AFTER INSERT WITH APPEND AS
		}
	case "OR":
		if !isConflictAction(w.word(i + 2)) {
			return
		}
	}
	if w.is(i-1, TokComma) || w.is(i+1, TokComma) || w.isSymbol(i-1, "=") {
		return // AFTER INSERT, UPDATE; ALGORITHM = MERGE
	}
	if w.is(i+1, TokLParen) && (word != "UPDATE" || !w.rules.MultiTable) {
		return // REPLACE(a, b, c), but UPDATE (a) JOIN b SET ... is a write
	}

	switch word {
	case "INSERT", "REPLACE":
		if w.rules.BareTargets {
			f.next, f.list = useTarget, useNone
		}
	case "DELETE":
		if w.rules.BareTargets || w.word(i+1) == "FROM" {
			f.next, f.list = useAliased, useNone
		}
		if w.rules.MultiTable {
			f.list = useAliased
		}
	case "UPDATE":
		f.next, f.update = useAliased, true
		if w.rules.MultiTable {
			f.next, f.list = useRead, useRead
		}
	case "MERGE":
		f.next, f.using = useTarget, true
	}
}

// on handles ON in CREATE INDEX i ON t, DROP TRIGGER g ON t and GRANT ... ON t.
func (w *tableWalker) on(i int) {
	f, main, next := w.top(), w.word(w.main), w.word(i+1)
	if f.on {
		f.on = main == "DROP" // DROP INDEX i ON t, j ON u
		if next != "DATABASE" && next != "ALL" {
			f.next = useObject
		}
		return
	}
	if !isPermissionStatement(main) {
		return
	}
	// The name of a table, or a type of object before it: ON SCHEMA s.
	switch after := w.word(i + 2); {
	case next == "", next == "TABLE", next == "OBJECT",
		after == "TO", after == "FROM",
		w.is(i+2, TokDot), w.is(i+2, TokComma), w.is(i+2, TokLParen):
		f.next, f.list = useObject, useObject
	}
}

// endsList reports whether the word at index i ends a list of tables. Many of
// the words can also be an alias in it: FROM a window, b.
func (w *tableWalker) endsList(i int) bool {
	prev, next := w.word(i-1), w.word(i+1)
	switch w.word(i) {
	case "WHERE":
		return !w.isPublication() // FOR TABLE a WHERE (i > 1), b
	case "HAVING":
		return true
	case "GROUP", "ORDER":
		return next == "BY" && !w.isIndexHintFor(i)
	case "WINDOW":
		return w.isIdent(i+1) && w.word(i+2) == "AS"
	case "FOR":
		switch next {
		case "UPDATE", "SHARE", "NO", "KEY", "XML", "JSON", "BROWSE":
			return true
		}
	case "UPDATE":
		return prev == "KEY" // ON DUPLICATE KEY UPDATE a = 1, b = 2
	case "SET":
		f := w.top()
		if f.update || prev == "UPDATE" {
			f.update = false
			return true
		}
	case "RETURNING":
		if w.reserved("RETURNING") {
			return true
		}
		if prev == "AS" || i+1 >= len(w.tokens) || w.is(i+1, TokComma) || w.is(i+1, TokLParen) {
			return false
		}
		switch next {
		case "FORCE", "IGNORE", "USE":
			return false // an index hint after an alias
		}
		return !isClauseBoundary(w.tokens[i+1])
	}
	return false
}

// isClauseBoundary reports whether t is a word that follows a table and its
// alias. Some of these words can be an alias themselves.
func isClauseBoundary(t Token) bool {
	switch t.Upper {
	case "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "NATURAL",
		"OUTER", "STRAIGHT_JOIN", "ON", "USING", "GROUP", "ORDER", "HAVING",
		"LIMIT", "OFFSET", "FETCH", "FOR", "UNION", "INTERSECT", "EXCEPT",
		"SET", "VALUES", "RETURNING", "WINDOW", "INTO", "WITH":
		return true
	}
	return false
}

// with registers the CTEs of the WITH clause at index i, if it is one.
func (w *tableWalker) with(i int) {
	recursive := w.rules.RecursiveCTEs || w.word(i+1) == "RECURSIVE"
	for _, def := range cteList(w.tokens, w.closes, i) {
		start := w.closes[def.open]
		if recursive {
			start = def.open
			if w.rules.ForwardCTEs {
				start = i
			}
		}
		w.starts[start] = append(w.starts[start], w.spelling(def.name))
	}
	w.show(i)
}

// cteDef is one name in a WITH clause.
type cteDef struct {
	name int // index of the name
	open int // index of the "(" that starts its query
}

// cteList reads the CTEs of the WITH clause at index i. It returns none for
// another use of the word, such as WITH (NOLOCK). closes comes from
// matchParens.
func cteList(tokens []Token, closes []int, i int) []cteDef {
	is := func(i int, kind TokenKind) bool { return i < len(tokens) && tokens[i].Kind == kind }
	keyword := func(i int, word string) bool { return i < len(tokens) && tokens[i].IsKeyword(word) }
	i++
	if keyword(i, "RECURSIVE") {
		i++
	}
	var defs []cteDef
	for i < len(tokens) && tokens[i].IsIdent() && !keyword(i, "AS") {
		def := cteDef{name: i}
		i++
		if is(i, TokLParen) {
			if closes[i] < 0 {
				break
			}
			i = closes[i] + 1
		}
		if !keyword(i, "AS") {
			break
		}
		i++
		if keyword(i, "NOT") {
			i++
		}
		if keyword(i, "MATERIALIZED") {
			i++
		}
		if !is(i, TokLParen) || closes[i] < 0 {
			break
		}
		def.open = i
		defs = append(defs, def)
		i = skipCTESearchCycle(tokens, closes[i]+1)
		if !is(i, TokComma) {
			break
		}
		i++
	}
	return defs
}

// matchParens returns, for each "(", the index of its ")". The value is -1 for
// a "(" that stays open and for every other token.
func matchParens(tokens []Token) []int {
	closes := make([]int, len(tokens))
	var open []int
	for i, t := range tokens {
		closes[i] = -1
		switch t.Kind {
		case TokLParen:
			open = append(open, i)
		case TokRParen:
			if n := len(open); n > 0 {
				closes[open[n-1]] = i
				open = open[:n-1]
			}
		}
	}
	return closes
}
