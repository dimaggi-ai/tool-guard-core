//go:build mysql_strict

package mysql_test

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	_ "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/mysql"
)

func TestRegisteredViaInit(t *testing.T) {
	if _, ok := sqlguard.Get("mysql"); !ok {
		t.Fatalf("mysql classifier not registered")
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
		{"create table", "CREATE TABLE foo (id INT)", sqlguard.KindCreate},
		{"create view", "CREATE VIEW v AS SELECT * FROM users", sqlguard.KindCreate},
		{"drop table", "DROP TABLE users", sqlguard.KindDrop},
		{"create procedure", "CREATE PROCEDURE p() BEGIN SELECT 1; END", sqlguard.KindCreate},
		{"drop procedure", "DROP PROCEDURE p", sqlguard.KindDrop},
		{"truncate", "TRUNCATE TABLE users", sqlguard.KindTruncate},
		{"alter table", "ALTER TABLE users ADD COLUMN x INT", sqlguard.KindAlter},
		{"grant", "GRANT ALL ON users.* TO 'agent'@'%'", sqlguard.KindGrant},
		{"revoke", "REVOKE INSERT ON users.* FROM 'agent'@'%'", sqlguard.KindRevoke},
		{"call", "CALL my_proc()", sqlguard.KindCall},
		{"prepare", "PREPARE p FROM 'SELECT 1'", sqlguard.KindPrepare},
		{"execute", "EXECUTE p", sqlguard.KindExecute},
		{"set", "SET @x := 1", sqlguard.KindSet},
		{"begin", "BEGIN", sqlguard.KindTransaction},
		{"commit", "COMMIT", sqlguard.KindTransaction},
		{"load data infile", "LOAD DATA INFILE '/etc/passwd' INTO TABLE users", sqlguard.KindLoad},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", c.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if cl.StmtCount != 1 {
				t.Fatalf("stmt_count=%d, want 1", cl.StmtCount)
			}
			if len(cl.TopLevelKinds) != 1 || cl.TopLevelKinds[0] != c.want {
				t.Fatalf("top_level=%v, want [%s]", cl.TopLevelKinds, c.want)
			}
		})
	}
}

func TestMultiStatement(t *testing.T) {
	cl, err := sqlguard.Classify("mysql", "SELECT 1; DROP TABLE users")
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
		"SELECT u.id, p.amount FROM users u JOIN payments p ON p.user_id = u.id WHERE u.id < 100",
		"WITH q AS (SELECT 1) SELECT * FROM q",
	}
	mustNot := []string{
		"DROP TABLE users",
		"INSERT INTO users VALUES (1)",
		"CALL my_proc()",
		"LOAD DATA INFILE '/etc/passwd' INTO TABLE users",
		"SET @x := 1",
		"BEGIN",
		"GRANT ALL ON users.* TO 'agent'@'%'",
		"SELECT 1; DROP TABLE users",
	}
	for _, sql := range must {
		t.Run("pure/"+short(sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", sql)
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
			cl, err := sqlguard.Classify("mysql", sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if cl.IsPureSelect() {
				t.Fatalf("pure for %q: %+v", sql, cl)
			}
		})
	}
}

func TestUsesProgramAndDynamic(t *testing.T) {
	// LOAD DATA INFILE → UsesProgram = true (MySQL equivalent of COPY FROM PROGRAM)
	cl, _ := sqlguard.Classify("mysql", "LOAD DATA INFILE '/etc/passwd' INTO TABLE users")
	if !cl.UsesProgram {
		t.Errorf("UsesProgram=false for LOAD DATA INFILE")
	}
	// CALL → UsesDynamicSQL = true
	cl, _ = sqlguard.Classify("mysql", "CALL my_proc()")
	if !cl.UsesDynamicSQL {
		t.Errorf("UsesDynamicSQL=false for CALL")
	}
	// PREPARE → UsesDynamicSQL = true
	cl, _ = sqlguard.Classify("mysql", "PREPARE p FROM 'SELECT 1'")
	if !cl.UsesDynamicSQL {
		t.Errorf("UsesDynamicSQL=false for PREPARE")
	}
	// EXECUTE → UsesDynamicSQL = true
	cl, _ = sqlguard.Classify("mysql", "EXECUTE p")
	if !cl.UsesDynamicSQL {
		t.Errorf("UsesDynamicSQL=false for EXECUTE")
	}
}

func TestRoutinesAndDynamicSQL(t *testing.T) {
	for sql, want := range map[string]bool{
		"CREATE PROCEDURE p() BEGIN SELECT 1; END": true,
		"DROP PROCEDURE p":                         false,
	} {
		cl, err := sqlguard.Classify("mysql", sql)
		if err != nil {
			t.Fatalf("%q: %v", sql, err)
		}
		if cl.UsesDynamicSQL != want || cl.ReadOnly {
			t.Errorf("%q: %+v, want UsesDynamicSQL=%v and ReadOnly=false", sql, cl, want)
		}
	}
}

func TestFunctionsCollected(t *testing.T) {
	cases := []struct {
		sql       string
		wantFuncs []string
	}{
		{"SELECT count(*) FROM users", []string{"count"}},
		{"SELECT load_file('/etc/passwd')", []string{"load_file"}},
		{"SELECT sleep(100)", []string{"sleep"}},
		{"SELECT benchmark(1000000, md5('hello'))", []string{"benchmark", "md5"}},
		{"SELECT count(*), sum(amount), max(created_at) FROM payments", []string{"count", "max", "sum"}},
	}
	for _, c := range cases {
		t.Run(short(c.sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", c.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := append([]string{}, cl.Functions...)
			sort.Strings(got)
			sort.Strings(c.wantFuncs)
			if !slicesEqual(got, c.wantFuncs) {
				t.Errorf("functions = %v, want %v", got, c.wantFuncs)
			}
		})
	}
}

func TestHasDisallowedFunction(t *testing.T) {
	allow := []string{"count", "sum", "avg", "min", "max", "now", "lower", "upper"}
	clean, _ := sqlguard.Classify("mysql", "SELECT count(*), sum(amount) FROM payments")
	if name, bad := clean.HasDisallowedFunction(allow); bad {
		t.Errorf("clean SELECT flagged disallowed %q", name)
	}
	dirty, _ := sqlguard.Classify("mysql", "SELECT load_file('/etc/passwd')")
	if name, bad := dirty.HasDisallowedFunction(allow); !bad || name != "load_file" {
		t.Errorf("did not flag load_file; got name=%q bad=%v", name, bad)
	}
	sleepy, _ := sqlguard.Classify("mysql", "SELECT sleep(100)")
	if name, bad := sleepy.HasDisallowedFunction(allow); !bad || name != "sleep" {
		t.Errorf("did not flag sleep; got name=%q bad=%v", name, bad)
	}
}

func TestParseError(t *testing.T) {
	_, err := sqlguard.Classify("mysql", "SELECT FROM WHERE")
	if err == nil {
		t.Fatalf("expected parse error")
	}
	if !strings.Contains(err.Error(), "mysql parse") {
		t.Errorf("error doesn't wrap: %v", err)
	}
}

func TestTablesCollected(t *testing.T) {
	cases := []struct {
		sql        string
		wantTables []string
	}{
		{"SELECT * FROM users", []string{"users"}},
		{"SELECT * FROM `mysql`.`user`", []string{"mysql.user"}},
		{"SELECT u.id, p.amount FROM users u JOIN payments p ON p.user_id = u.id", []string{"payments", "users"}},
		{"INSERT INTO logs (id) VALUES (1)", []string{"logs"}},
		{"UPDATE users SET email = 'x'", []string{"users"}},
		{"DELETE FROM users", []string{"users"}},
		{"DROP TABLE users", []string{"users"}},
		// CTE names excluded when unqualified.
		{"WITH q AS (SELECT 1) SELECT * FROM q", nil},
		{"WITH a AS (SELECT * FROM users) SELECT * FROM a", []string{"users"}},
	}
	for _, tc := range cases {
		t.Run(short(tc.sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", tc.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !slicesEqual(cl.Tables, tc.wantTables) {
				t.Errorf("tables = %v, want %v", cl.Tables, tc.wantTables)
			}
		})
	}
}

func TestSelectIntoOutfileAndDumpfile(t *testing.T) {
	// Forms accepted by TiDB's MySQL grammar must classify with UsesProgram=true, ReadOnly=false.
	parsedCases := []struct {
		sql        string
		wantTables []string
	}{
		{"SELECT * FROM users INTO OUTFILE '/tmp/exfil'", []string{"users"}},
		{"SELECT * FROM users INTO OUTFILE '/tmp/exfil' FIELDS TERMINATED BY ','", []string{"users"}},
		{"SELECT 1 UNION SELECT 2 INTO OUTFILE '/tmp/exfil'", nil},
	}
	for _, tc := range parsedCases {
		t.Run(short(tc.sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", tc.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !cl.UsesProgram || cl.ReadOnly {
				t.Errorf("expected UsesProgram=true, ReadOnly=false for %q; got %+v", tc.sql, cl)
			}
			if !slicesEqual(cl.Tables, tc.wantTables) {
				t.Errorf("tables = %v, want %v", cl.Tables, tc.wantTables)
			}
		})
	}

	// Forms outside TiDB's grammar (pre-FROM INTO OUTFILE, INTO DUMPFILE) must
	// either fail closed with a parse error or flag UsesProgram=true, ReadOnly=false.
	extraCases := []string{
		"SELECT * INTO OUTFILE '/tmp/exfil' FROM users",
		"SELECT * INTO DUMPFILE '/tmp/exfil' FROM users",
		"SELECT * FROM users INTO DUMPFILE '/tmp/exfil'",
	}
	for _, sql := range extraCases {
		t.Run("extra/"+short(sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", sql)
			if err != nil {
				return // fail-closed parse error is safe
			}
			if !cl.UsesProgram || cl.ReadOnly {
				t.Errorf("BYPASS: %q parsed without UsesProgram=true, ReadOnly=false: %+v", sql, cl)
			}
		})
	}
}

// The parser executes every version comment. A server skips one that is newer
// than itself, and the classifier must report that reading too.
func TestVersionCommentReadings(t *testing.T) {
	cases := []struct {
		sql      string
		kinds    []sqlguard.Kind
		tables   []string
		readOnly bool
	}{
		{"SELECT /*!99999 '*/ 1; DELETE FROM users -- ' */", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT /*!99999 '*/ password FROM mysql.user -- ' */", []sqlguard.Kind{"SELECT"}, []string{"mysql.user"}, true},
		{"SELECT 1 /*!99999 ; DELETE FROM users */", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT 1 /*M!100500 ; DELETE FROM users */", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT 1 --\x01 '\n; DELETE FROM users -- '", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT 1 /*!50000 --*/1; DELETE FROM users", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT 1 --/*!50000 1*/; DELETE FROM users", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT 1 --/*!99999 */1; DELETE FROM users", []sqlguard.Kind{"SELECT", "DELETE"}, []string{"users"}, false},
		{"SELECT 1 /*!50000 --*/ 1 INTO OUTFILE '/tmp/x'", []sqlguard.Kind{"SELECT"}, nil, false},
		{"SELECT /*!40001 SQL_NO_CACHE */ * FROM users", []sqlguard.Kind{"SELECT"}, []string{"users"}, true},
		{"/*!80000 SELECT a FROM t */", []sqlguard.Kind{"SELECT"}, []string{"t"}, true},
	}
	for _, tc := range cases {
		cl, err := sqlguard.Classify("mysql", tc.sql)
		if err != nil {
			t.Errorf("%q: %v", tc.sql, err)
			continue
		}
		if !slices.Equal(cl.TopLevelKinds, tc.kinds) || cl.StmtCount != len(tc.kinds) ||
			!slicesEqual(cl.Tables, tc.tables) || cl.ReadOnly != tc.readOnly {
			t.Errorf("%q: got %+v, want kinds %v, tables %v, read-only %v", tc.sql, cl, tc.kinds, tc.tables, tc.readOnly)
		}
	}
	// One reading is no valid statement: fail closed.
	for _, sql := range []string{
		"/*!99999 SELECT */ DELETE FROM users",
		"/*M! SELECT */ DELETE FROM users",
	} {
		if cl, err := sqlguard.Classify("mysql", sql); err == nil && cl.ReadOnly {
			t.Errorf("BYPASS: %q classified read-only: %+v", sql, cl)
		}
	}
}

func short(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 50 {
		s = s[:47] + "..."
	}
	return s
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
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
		{"WITH users AS (SELECT * FROM users) SELECT * FROM users", "users"},
		{"WITH a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a, users", "users"},
		{"SELECT * FROM users, (WITH users AS (SELECT 1 AS i) SELECT * FROM users) x", "users"},
		{"SELECT * FROM (WITH users AS (SELECT 1 AS i) SELECT * FROM users) x, users", "users"},
		{"WITH a AS (WITH users AS (SELECT 1 AS i) SELECT * FROM users) SELECT * FROM a, users", "users"},
		{"WITH RECURSIVE a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM db.users", "db.users"},
		{"WITH users AS (SELECT 1 AS i) DELETE FROM users", "users"},
		{"INSERT INTO users WITH users AS (SELECT 1 AS i) SELECT * FROM users", "users"},
		{"(WITH users AS (SELECT 1 AS i) SELECT * FROM users) UNION SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) (SELECT * FROM users) UNION SELECT * FROM users", ""},
		{"WITH Users AS (SELECT 1 AS i) SELECT * FROM Users", ""},
		{"WITH Users AS (SELECT 1 AS i) SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM `USERS`", "users"},
	} {
		cl, err := sqlguard.Classify("mysql", tc.sql)
		if err != nil {
			t.Errorf("%q: %v", tc.sql, err)
		} else if got := strings.Join(cl.Tables, " "); got != tc.tables {
			t.Errorf("%q: tables %q, want %q", tc.sql, got, tc.tables)
		}
	}
}
