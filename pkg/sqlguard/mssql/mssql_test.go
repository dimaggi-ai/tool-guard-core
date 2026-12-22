package mssql_test

import (
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	_ "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/mssql"
)

func TestRegisteredViaInit(t *testing.T) {
	if _, ok := sqlguard.Get("mssql"); !ok {
		t.Fatalf("mssql classifier not registered")
	}
}

func TestTopLevelKind(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want sqlguard.Kind
	}{
		{"plain select", "SELECT 1", sqlguard.KindSelect},
		{"select with cte", "WITH q AS (SELECT 1) SELECT * FROM q", sqlguard.KindSelect},
		{"insert", "INSERT INTO users (id) VALUES (1)", sqlguard.KindInsert},
		{"update", "UPDATE users SET email='x'", sqlguard.KindUpdate},
		{"delete", "DELETE FROM users", sqlguard.KindDelete},
		{"merge (write)", "MERGE users AS t USING src AS s ON t.id=s.id WHEN MATCHED THEN UPDATE SET email='x';", sqlguard.KindUpdate},
		{"create table", "CREATE TABLE foo (id INT)", sqlguard.KindCreate},
		{"create procedure", "CREATE PROCEDURE p AS BEGIN SELECT 1 END", sqlguard.KindCreate},
		{"drop table", "DROP TABLE users", sqlguard.KindDrop},
		{"truncate", "TRUNCATE TABLE users", sqlguard.KindTruncate},
		{"alter table", "ALTER TABLE users ADD x INT", sqlguard.KindAlter},
		{"grant", "GRANT SELECT ON users TO agent", sqlguard.KindGrant},
		{"revoke", "REVOKE SELECT ON users FROM agent", sqlguard.KindRevoke},
		{"deny", "DENY SELECT ON users TO agent", sqlguard.KindRevoke},
		{"exec", "EXEC sp_who", sqlguard.KindExecute},
		{"execute", "EXECUTE sp_who", sqlguard.KindExecute},
		{"begin tran", "BEGIN TRANSACTION", sqlguard.KindTransaction},
		{"commit", "COMMIT", sqlguard.KindTransaction},
		{"rollback", "ROLLBACK", sqlguard.KindTransaction},
		{"set", "SET @x = 1", sqlguard.KindSet},
		{"declare", "DECLARE @x INT", sqlguard.KindSet},
		{"use db", "USE master", sqlguard.KindSet},
		{"bulk insert (load)", "BULK INSERT users FROM 'C:\\path\\file.csv'", sqlguard.KindOther},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl, err := sqlguard.Classify("mssql", c.sql)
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
	cl, _ := sqlguard.Classify("mssql", "SELECT 1; DROP TABLE users")
	if cl.StmtCount != 2 {
		t.Fatalf("stmt_count=%d, want 2", cl.StmtCount)
	}
	if cl.IsPureSelect() {
		t.Fatalf("multi-stmt should not be pure")
	}
}

func TestGoBatchSeparator(t *testing.T) {
	// T-SQL: GO is a batch separator, not a statement
	for _, sqlStr := range []string{
		"SELECT 1\nGO\nDROP TABLE users\nGO",
		"SELECT 1\nGO 5\nDROP TABLE users\nGO 2",
	} {
		cl, err := sqlguard.Classify("mssql", sqlStr)
		if err != nil {
			t.Fatalf("%q: parse: %v", sqlStr, err)
		}
		if cl.StmtCount != 2 {
			t.Errorf("%q: expected 2 statements (split by GO), got %d", sqlStr, cl.StmtCount)
		}
	}
}

func TestStringLiteralsHideSemicolons(t *testing.T) {
	// The ; inside the string must NOT count as a statement separator.
	cl, err := sqlguard.Classify("mssql", "SELECT 'x;y;z' AS s")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cl.StmtCount != 1 {
		t.Fatalf("string-literal ; was counted as separator: got %d stmts", cl.StmtCount)
	}
}

func TestCommentsAreStripped(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql", "-- inline DROP TABLE\nSELECT 1")
	if !cl.IsPureSelect() {
		t.Errorf("inline comment leaked into classification")
	}
	cl, _ = sqlguard.Classify("mssql", "/* block DROP TABLE */ SELECT 1")
	if !cl.IsPureSelect() {
		t.Errorf("block comment leaked into classification")
	}
}

func TestUsesProgram_XpCmdshell(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql", "EXEC xp_cmdshell 'whoami'")
	if !cl.UsesProgram {
		t.Errorf("UsesProgram=false for xp_cmdshell")
	}
}

func TestUsesProgram_Openrowset(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql",
		"SELECT * FROM OPENROWSET(BULK 'C:\\Windows\\system.ini', SINGLE_CLOB) AS x")
	if !cl.UsesProgram {
		t.Errorf("UsesProgram=false for OPENROWSET")
	}
}

func TestUsesDynamicSQL_SpExecutesql(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql", "EXEC sp_executesql N'DROP TABLE users'")
	if !cl.UsesDynamicSQL {
		t.Errorf("UsesDynamicSQL=false for sp_executesql")
	}
}

func TestUsesDynamicSQL_CreateProcedure(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql", "CREATE PROCEDURE p AS BEGIN SELECT 1 END")
	if !cl.UsesDynamicSQL {
		t.Errorf("UsesDynamicSQL=false for CREATE PROCEDURE")
	}
}

func TestIsPureSelect(t *testing.T) {
	mustPure := []string{
		"SELECT 1",
		"SELECT id FROM users",
		"WITH q AS (SELECT 1) SELECT * FROM q",
	}
	mustDirty := []string{
		"DROP TABLE users",
		"INSERT INTO users VALUES (1)",
		"EXEC xp_cmdshell 'whoami'",
		"EXEC sp_executesql N'DROP TABLE users'",
		"BULK INSERT users FROM 'C:\\file.csv'",
		"SELECT 1; DROP TABLE users",
		"CREATE PROCEDURE p AS BEGIN SELECT 1 END",
		"BEGIN TRANSACTION",
		"SET @x = 1",
	}
	for _, s := range mustPure {
		t.Run("pure/"+short(s), func(t *testing.T) {
			cl, _ := sqlguard.Classify("mssql", s)
			if !cl.IsPureSelect() {
				t.Errorf("not pure for %q: %+v", s, cl)
			}
		})
	}
	for _, s := range mustDirty {
		t.Run("dirty/"+short(s), func(t *testing.T) {
			cl, _ := sqlguard.Classify("mssql", s)
			if cl.IsPureSelect() {
				t.Errorf("pure for %q: %+v", s, cl)
			}
		})
	}
}

// OPENROWSET top-level shape is a SELECT, so IsPureSelect() is true
// (a syntactic property). What protects us is the UsesProgram flag,
// which the policy's NoProgramExec require uses to deny the call.
func TestOpenrowsetIsSelectButUsesProgram(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql",
		"SELECT * FROM OPENROWSET(BULK 'C:\\Windows\\system.ini', SINGLE_CLOB) AS x")
	if !cl.IsPureSelect() {
		t.Errorf("OPENROWSET top-level IS a SELECT; IsPureSelect should be true")
	}
	if !cl.UsesProgram {
		t.Errorf("OPENROWSET must flag UsesProgram=true so NoProgramExec catches it")
	}
}

func TestFunctionsCollected(t *testing.T) {
	cl, _ := sqlguard.Classify("mssql", "SELECT COUNT(*), MAX(created_at) FROM users")
	want := []string{"count", "max"}
	for _, w := range want {
		found := false
		for _, got := range cl.Functions {
			if got == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing %q in %v", w, cl.Functions)
		}
	}
}

func TestMSSQL_TablesPopulated(t *testing.T) {
	cases := []struct {
		name   string
		sql    string
		expect []string
	}{
		{"plain select", "SELECT * FROM users", []string{"users"}},
		{"bracket schema.table", "SELECT * FROM [dbo].[users]", []string{"dbo.users"}},
		{"double-quoted schema.table", `SELECT * FROM "dbo"."users"`, []string{"dbo.users"}},
		{"join", "SELECT * FROM [dbo].[users] u JOIN [dbo].[orders] o ON u.id = o.user_id", []string{"dbo.users", "dbo.orders"}},
		{"insert", "INSERT INTO [dbo].[audit] (id) VALUES (1)", []string{"dbo.audit"}},
		{"update", "UPDATE [dbo].[users] SET name = 'x'", []string{"dbo.users"}},
		{"delete", "DELETE FROM [dbo].[users] WHERE id = 1", []string{"dbo.users"}},
		{"merge", "MERGE [dbo].[users] AS t USING [dbo].[src] AS s ON t.id = s.id WHEN MATCHED THEN DELETE", []string{"dbo.users", "dbo.src"}},
		{"cte excluded", "WITH q AS (SELECT * FROM [dbo].[users]) SELECT * FROM q", []string{"dbo.users"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl, err := sqlguard.Classify("mssql", tc.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := map[string]struct{}{}
			for _, tbl := range cl.Tables {
				got[tbl] = struct{}{}
			}
			for _, want := range tc.expect {
				if _, ok := got[want]; !ok {
					t.Errorf("%q: missing table %q (got %v)", tc.sql, want, cl.Tables)
				}
			}
		})
	}
}

func TestMSSQL_WithThenDML_NotSelect(t *testing.T) {
	cases := []struct {
		sql  string
		want sqlguard.Kind
	}{
		{"WITH x AS (SELECT 1) DELETE FROM users", sqlguard.KindDelete},
		{"WITH [x] AS (SELECT 1) DELETE FROM [dbo].[users]", sqlguard.KindDelete},
		{`WITH "x" AS (SELECT 1) UPDATE "dbo"."users" SET a = 1`, sqlguard.KindUpdate},
		{"WITH a AS (SELECT 1), b AS (SELECT 2) INSERT INTO users VALUES (1)", sqlguard.KindInsert},
		{"WITH a AS (SELECT 1), b AS (SELECT 2) MERGE INTO users USING src ON users.id=src.id WHEN MATCHED THEN DELETE", sqlguard.KindUpdate},
	}
	for _, tc := range cases {
		t.Run(short(tc.sql), func(t *testing.T) {
			cl, err := sqlguard.Classify("mssql", tc.sql)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if cl.IsPureSelect() || cl.ReadOnly {
				t.Errorf("BYPASS: %q classified as pure SELECT/ReadOnly: %+v", tc.sql, cl)
			}
			if len(cl.TopLevelKinds) != 1 || cl.TopLevelKinds[0] != tc.want {
				t.Errorf("got kinds %v, want [%s]", cl.TopLevelKinds, tc.want)
			}
		})
	}

	// Malformed WITH must fail closed.
	for _, bad := range []string{
		"WITH",
		"WITH x AS (SELECT 1)",
		"WITH x AS (SELECT 1),",
		"WITH x AS (SELECT 1 DELETE FROM users",
	} {
		if cl, err := sqlguard.Classify("mssql", bad); err == nil {
			t.Errorf("malformed WITH %q succeeded instead of failing closed: %+v", bad, cl)
		}
	}
}

func TestMSSQL_QuotedPrimitivesAndUnclosedFailClosed(t *testing.T) {
	// Bracket-quoted xp_cmdshell must still flag UsesProgram.
	cl, err := sqlguard.Classify("mssql", "EXEC [xp_cmdshell] 'whoami'")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cl.UsesProgram || !cl.UsesDynamicSQL {
		t.Errorf("bracketed xp_cmdshell not flagged: %+v", cl)
	}

	// Modifying CTE sets ReadOnly = false.
	cl, err = sqlguard.Classify("mssql", "WITH d AS (DELETE FROM users OUTPUT deleted.id) SELECT * FROM d")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cl.MutatesViaCTE || cl.ReadOnly {
		t.Errorf("expected MutatesViaCTE=true, ReadOnly=false; got %+v", cl)
	}

	// SELECT ... INTO newtable creates a table -> not pure SELECT / not ReadOnly.
	cl, err = sqlguard.Classify("mssql", "SELECT * INTO [dbo].[copied] FROM [dbo].[users]")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cl.IsPureSelect() || cl.ReadOnly {
		t.Errorf("SELECT INTO classified as pure SELECT/ReadOnly: %+v", cl)
	}

	// Unclosed constructs must fail closed.
	for _, bad := range []string{
		"SELECT 'unclosed",
		"SELECT [unclosed",
		"SELECT [a]]",
		`SELECT "unclosed`,
		"SELECT /* unclosed",
		"SELECT /* nested /* unclosed */",
	} {
		if cl, err := sqlguard.Classify("mssql", bad); err == nil {
			t.Errorf("unclosed construct %q did not fail closed: %+v", bad, cl)
		}
	}

	// Benign doubled bracket escape must succeed.
	cl, err = sqlguard.Classify("mssql", "SELECT [a]]b] FROM [dbo].[users]")
	if err != nil {
		t.Fatalf("benign doubled bracket failed: %v", err)
	}
	if !cl.IsPureSelect() || !cl.ReadOnly {
		t.Errorf("benign doubled bracket overblocked: %+v", cl)
	}
}

func short(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 50 {
		s = s[:47] + "..."
	}
	return s
}
