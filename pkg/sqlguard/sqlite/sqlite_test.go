//go:build sqlite_strict

package sqlite_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	_ "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/sqlite"
)

func TestRegisteredViaInit(t *testing.T) {
	if _, ok := sqlguard.Get("sqlite"); !ok {
		t.Fatalf("sqlite classifier not registered")
	}
}

func TestTopLevelKind(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want sqlguard.Kind
	}{
		{"plain select", "SELECT 1", sqlguard.KindSelect},
		{"insert", "INSERT INTO users (id) VALUES (1)", sqlguard.KindInsert},
		{"update", "UPDATE users SET email='x'", sqlguard.KindUpdate},
		{"delete", "DELETE FROM users", sqlguard.KindDelete},
		{"create table", "CREATE TABLE foo (id INTEGER)", sqlguard.KindCreate},
		{"create view", "CREATE VIEW v AS SELECT * FROM users", sqlguard.KindCreate},
		{"create trigger", "CREATE TRIGGER t AFTER INSERT ON users BEGIN UPDATE users SET email='x'; END", sqlguard.KindCreate},
		{"drop table", "DROP TABLE users", sqlguard.KindDrop},
		{"alter table", "ALTER TABLE users ADD COLUMN x INTEGER", sqlguard.KindAlter},
		{"begin", "BEGIN", sqlguard.KindTransaction},
		{"commit", "COMMIT", sqlguard.KindTransaction},
		{"rollback", "ROLLBACK", sqlguard.KindTransaction},
		{"pragma", "PRAGMA journal_mode = WAL", sqlguard.KindSet},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl, err := sqlguard.Classify("sqlite", c.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if cl.StmtCount != 1 {
				t.Fatalf("stmt_count=%d, want 1", cl.StmtCount)
			}
			if cl.TopLevelKinds[0] != c.want {
				t.Fatalf("top_level=%v, want [%s]", cl.TopLevelKinds, c.want)
			}
		})
	}
}

func TestMultiStatement(t *testing.T) {
	cl, err := sqlguard.Classify("sqlite", "SELECT 1; DROP TABLE users")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cl.StmtCount != 2 {
		t.Fatalf("stmt_count=%d, want 2", cl.StmtCount)
	}
	if cl.IsPureSelect() {
		t.Fatalf("IsPureSelect() = true; multi-stmt input must NOT be pure SELECT")
	}
}

func TestIsPureSelect(t *testing.T) {
	must := []string{
		"SELECT 1",
		"SELECT id, email FROM users",
		"SELECT count(*) FROM payments",
		"WITH q AS (SELECT 1) SELECT * FROM q",
	}
	mustNot := []string{
		"DROP TABLE users",
		"INSERT INTO users VALUES (1)",
		"BEGIN",
		"PRAGMA journal_mode = WAL",
		"CREATE TRIGGER t AFTER INSERT ON users BEGIN UPDATE users SET email='x'; END",
		"SELECT 1; DROP TABLE users",
	}
	for _, sql := range must {
		t.Run("pure/"+short(sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("sqlite", sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !cl.IsPureSelect() {
				t.Fatalf("not pure for %q: %+v", sql, cl)
			}
		})
	}
	for _, sql := range mustNot {
		t.Run("dirty/"+short(sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("sqlite", sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if cl.IsPureSelect() {
				t.Fatalf("pure for %q: %+v", sql, cl)
			}
		})
	}
}

// SQLite statement shapes that rqlite/sql does NOT grammar-parse are
// caught by the pre-classifier and surfaced with explicit Kinds so
// policies can route them rather than fail-closed.
func TestPreClassifierHandlesUnsupportedStatements(t *testing.T) {
	cases := map[string]struct {
		kind        sqlguard.Kind
		usesProgram bool
	}{
		"VACUUM": {sqlguard.KindOther, false},
		"ATTACH DATABASE '/etc/passwd' AS attacker": {sqlguard.KindOther, true},
		"DETACH DATABASE attacker":                  {sqlguard.KindOther, false},
		"SAVEPOINT my_save":                         {sqlguard.KindTransaction, false},
		"RELEASE my_save":                           {sqlguard.KindTransaction, false},
	}
	for sql, want := range cases {
		t.Run(short(sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("sqlite", sql)
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if len(cl.TopLevelKinds) != 1 || cl.TopLevelKinds[0] != want.kind {
				t.Errorf("kind=%v, want [%s]", cl.TopLevelKinds, want.kind)
			}
			if cl.UsesProgram != want.usesProgram {
				t.Errorf("uses_program=%v, want %v", cl.UsesProgram, want.usesProgram)
			}
		})
	}
}

// A statement after one that the pre-classifier knows must not be lost.
func TestPreClassifierReadsTheWholeInput(t *testing.T) {
	for _, in := range []string{
		"VACUUM; DELETE FROM users",
		"VACUUM;DELETE FROM users",
		"ATTACH DATABASE 'x.db' AS x; DELETE FROM x.users",
		"DETACH DATABASE x; SELECT 1",
		"SELECT 1; VACUUM",
		"/* a */ -- b\r\nVACUUM; DROP TABLE users",
		"VACUUM; SELECT 'unclosed",
	} {
		if cl, err := sqlguard.Classify("sqlite", in); err == nil {
			t.Errorf("%q: classified as %+v, want an error", in, cl)
		}
	}
	for in, want := range map[string]sqlguard.Kind{
		"VACUUM;":                     sqlguard.KindOther,
		"/* a */ -- b\nVACUUM main ;": sqlguard.KindOther,
		"-- a\nATTACH 'x.db' AS x;":   sqlguard.KindOther,
		"SAVEPOINT a;":                sqlguard.KindTransaction,
		"RELEASE SAVEPOINT a;":        sqlguard.KindTransaction,
	} {
		cl, err := sqlguard.Classify("sqlite", in)
		if err != nil || cl.StmtCount != 1 || cl.TopLevelKinds[0] != want {
			t.Errorf("%q: %+v, %v, want one %s statement", in, cl, err, want)
		}
	}
	cl, err := sqlguard.Classify("sqlite", "SAVEPOINT a; DELETE FROM users; RELEASE a")
	want := []sqlguard.Kind{sqlguard.KindTransaction, sqlguard.KindDelete, sqlguard.KindTransaction}
	if err != nil || !slices.Equal(cl.TopLevelKinds, want) || !slices.Equal(cl.Tables, []string{"users"}) {
		t.Errorf("savepoint batch: %+v, %v, want kinds %v and table users", cl, err, want)
	}
}

// The parser panics on these valid statements. That must be an error for the
// caller and not the end of the process.
func TestParserPanicIsAnError(t *testing.T) {
	for _, in := range []string{
		"CREATE TABLE t (CONSTRAINT c CHECK (b != a), a, b)",
		"CREATE TABLE t (a, CONSTRAINT one CONSTRAINT two CHECK (a > 1))",
		"SELECT 1; CREATE TABLE t (CONSTRAINT c CHECK (b != a), a, b)",
	} {
		cl, err := sqlguard.Classify("sqlite", in)
		if err == nil || cl.ReadOnly || cl.StmtCount != 0 {
			t.Errorf("%q: %+v, %v, want an error and no classification", in, cl, err)
		}
	}
}

func TestFunctionsCollected(t *testing.T) {
	cases := []struct {
		sql       string
		wantFuncs []string
	}{
		{"SELECT count(*) FROM users", []string{"count"}},
		{"SELECT count(*), sum(amount), max(created_at) FROM payments", []string{"count", "max", "sum"}},
		{"SELECT json_extract(data, '$.email') FROM users", []string{"json_extract"}},
	}
	for _, c := range cases {
		t.Run(short(c.sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("sqlite", c.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			for _, want := range c.wantFuncs {
				found := false
				for _, got := range cl.Functions {
					if got == want {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("missing %q in %v", want, cl.Functions)
				}
			}
		})
	}
}

func TestTablesCollected(t *testing.T) {
	cases := []struct {
		sql        string
		wantTables []string
	}{
		{"SELECT * FROM users", []string{"users"}},
		{"SELECT * FROM main.users", []string{"main.users"}},
		{`SELECT * FROM "sqlite_master"`, []string{"sqlite_master"}},
		{"SELECT u.id, p.amount FROM users u JOIN payments p ON p.user_id = u.id", []string{"payments", "users"}},
		{"INSERT INTO logs (id) VALUES (1)", []string{"logs"}},
		{"UPDATE users SET email = 'x'", []string{"users"}},
		{"DELETE FROM users", []string{"users"}},
		{"DROP TABLE users", []string{"users"}},
		{"CREATE TABLE foo (id INTEGER)", []string{"foo"}},
		{"ALTER TABLE users ADD COLUMN x INTEGER", []string{"users"}},
		// CTE names excluded when unqualified; tables inside CTE bodies still collected.
		{"WITH q AS (SELECT 1) SELECT * FROM q", nil},
		{"WITH a AS (SELECT * FROM users) SELECT * FROM a", []string{"users"}},
		{"WITH a AS (SELECT * FROM users), b AS (SELECT * FROM orders) SELECT * FROM a JOIN b ON a.id = b.id", []string{"orders", "users"}},
	}
	for _, tc := range cases {
		t.Run(short(tc.sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("sqlite", tc.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(cl.Tables) != len(tc.wantTables) {
				t.Fatalf("tables = %v, want %v", cl.Tables, tc.wantTables)
			}
			for i := range tc.wantTables {
				if cl.Tables[i] != tc.wantTables[i] {
					t.Errorf("tables = %v, want %v", cl.Tables, tc.wantTables)
					break
				}
			}
		})
	}

	// Functions inside CTE bodies must also be collected (rqlite Walk skips WithClause.CTEs).
	cl, err := sqlguard.Classify("sqlite", "WITH a AS (SELECT json_extract(data, '$.x') FROM users) SELECT * FROM a")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(cl.Functions) != 1 || cl.Functions[0] != "json_extract" {
		t.Errorf("CTE function not collected: got %v, want [json_extract]", cl.Functions)
	}

	// Bracket-quoted identifiers are unsupported by rqlite/sql and must fail closed.
	if _, err := sqlguard.Classify("sqlite", "SELECT * FROM [sqlite_master]"); err == nil {
		t.Errorf("expected fail-closed parse error on unsupported bracket identifier in rqlite/sql")
	}
}

func short(s string) string {
	if len(s) > 50 {
		s = s[:47] + "..."
	}
	return strings.ReplaceAll(s, "\n", " ")
}

// TestCTEScopes checks that a CTE hides a table of the same name only where the
// CTE is visible, and never the target of a write.
func TestCTEScopes(t *testing.T) {
	for _, tc := range []struct{ sql, tables string }{
		{"WITH x AS (SELECT * FROM users) SELECT * FROM x", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM users", ""},
		{"WITH users AS (SELECT 1 AS i), a AS (SELECT * FROM users) SELECT * FROM a", ""},
		{"WITH RECURSIVE users AS (SELECT 1 AS i UNION ALL SELECT i FROM users) SELECT * FROM users", ""},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM users; SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM a WHERE i IN (SELECT i FROM users)", "a"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM a WHERE i IN users", "a"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM a WHERE i IN main.users", "a main.users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM \"USERS\"", ""},
		{"WITH \"\u212a\" AS (SELECT 1 AS i) SELECT * FROM k", "k"},
		{"WITH users AS (SELECT * FROM users) SELECT * FROM users", ""},
		{"WITH a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a", ""},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM main.users", "main.users"},
		{"WITH users AS (SELECT 1 AS i) INSERT INTO users SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) UPDATE users SET a = 1", "users"},
		{"WITH users AS (SELECT 1 AS i) DELETE FROM users", "users"},
	} {
		cl, err := sqlguard.Classify("sqlite", tc.sql)
		if err != nil {
			t.Errorf("%q: %v", tc.sql, err)
		} else if got := strings.Join(cl.Tables, " "); got != tc.tables {
			t.Errorf("%q: tables %q, want %q", tc.sql, got, tc.tables)
		}
	}
}

// TestSubqueries puts a subquery in every place that takes an expression: its
// tables and functions must be reported from there too.
func TestSubqueries(t *testing.T) {
	const subquery = "(SELECT load_extension(x) FROM secrets)"
	for _, sql := range []string{
		"SELECT ?", "SELECT -?", "SELECT NOT ?", "SELECT (?)", "SELECT (1, ?)", "SELECT ? + 1", "SELECT 1 + ?",
		"SELECT ? ISNULL", "SELECT ? NOTNULL", "SELECT ? NOT NULL", "SELECT ? IS NULL",
		"SELECT ? BETWEEN 1 AND 2", "SELECT 1 BETWEEN ? AND 2", "SELECT 1 BETWEEN 1 AND ?",
		"SELECT ? LIKE 'a'", "SELECT 'a' LIKE ?", "SELECT ? COLLATE nocase", "SELECT CAST(? AS TEXT)",
		"SELECT CASE ? WHEN 1 THEN 2 END", "SELECT CASE WHEN ? THEN 2 END", "SELECT CASE WHEN 1 THEN ? END",
		"SELECT CASE WHEN 1 THEN 2 ELSE ? END",
		"SELECT EXISTS ?", "SELECT NOT EXISTS ?", "SELECT 1 IN ?", "SELECT 1 NOT IN ?", "SELECT 1 IN (1, ?)",
		"SELECT abs(?)", "SELECT count(*) FILTER (WHERE ?)", "SELECT sum(1) OVER (PARTITION BY ?)",
		"SELECT sum(1) OVER (ORDER BY ?)", "SELECT sum(1) OVER w FROM a WINDOW w AS (PARTITION BY ?)",
		"SELECT * FROM ?", "SELECT * FROM json_each(?)", "SELECT * FROM a JOIN b ON ?", "SELECT * FROM a WHERE ?",
		"SELECT 1 FROM a GROUP BY ?", "SELECT 1 FROM a GROUP BY 1 HAVING ?", "SELECT 1 FROM a ORDER BY ?",
		"SELECT 1 LIMIT ?", "SELECT 1 LIMIT 1 OFFSET ?", "SELECT 1 UNION SELECT ?", "VALUES (?)",
		"WITH a AS (SELECT ?) SELECT * FROM a",
		"INSERT INTO a (i) VALUES (?)", "INSERT INTO a (i) SELECT ?",
		"INSERT INTO a (i) VALUES (1) ON CONFLICT (i) DO UPDATE SET i = ?",
		"INSERT INTO a (i) VALUES (1) ON CONFLICT (i) DO UPDATE SET i = 1 WHERE ?",
		"INSERT INTO a (i) VALUES (1) RETURNING ?",
		"UPDATE a SET i = ?", "UPDATE a SET i = 1 WHERE ?", "UPDATE a SET i = 1 RETURNING ?",
		"DELETE FROM a WHERE ?", "DELETE FROM a RETURNING ?",
		"CREATE TABLE a AS SELECT ?", "CREATE VIEW a AS SELECT ?",
		"CREATE TRIGGER g AFTER INSERT ON a WHEN ? BEGIN DELETE FROM b; END",
		"CREATE TRIGGER g AFTER INSERT ON a BEGIN DELETE FROM b WHERE ?; END",
	} {
		sql = strings.ReplaceAll(sql, "?", subquery)
		cl, err := sqlguard.Classify("sqlite", sql)
		if err != nil {
			t.Errorf("%q: %v", sql, err)
			continue
		}
		if !slices.Contains(cl.Tables, "secrets") || !slices.Contains(cl.Functions, "load_extension") {
			t.Errorf("%q: tables %q, functions %q, want secrets and load_extension", sql, cl.Tables, cl.Functions)
		}
	}
	for sql, want := range map[string]string{
		"SELECT 1 WHERE 1 IN secrets":                "secrets",
		"SELECT * FROM a WHERE i NOT IN main.users":  "a main.users",
		"SELECT * FROM a WHERE i IN json_each(a.j)":  "a",
		"SELECT * FROM a WHERE i IN (b, c)":          "a",
		"DELETE FROM a WHERE i IN secrets":           "a secrets",
		"SELECT * FROM a WHERE i IN (1) AND b = c.d": "a",
	} {
		cl, err := sqlguard.Classify("sqlite", sql)
		if err != nil {
			t.Errorf("%q: %v", sql, err)
		} else if got := strings.Join(cl.Tables, " "); got != want {
			t.Errorf("%q: tables %q, want %q", sql, got, want)
		}
	}
}

// TestUnfinishedStatement checks that text the parser cannot finish is an error
// and not the end of the input.
func TestUnfinishedStatement(t *testing.T) {
	for _, in := range []string{
		"SELECT 1; DELETE FROM",
		"SELECT 1; DELETE",
		"SELECT 1; INSERT INTO t (a",
		"SELECT",
	} {
		if cl, err := sqlguard.Classify("sqlite", in); err == nil {
			t.Errorf("%q: classified as %+v, want an error", in, cl)
		}
	}
	for _, in := range []string{"SELECT 1", "SELECT 1;", "SELECT 1; -- done"} {
		if cl, err := sqlguard.Classify("sqlite", in); err != nil || !cl.IsPureSelect() {
			t.Errorf("%q: %+v, %v, want a read-only statement", in, cl, err)
		}
	}
}
