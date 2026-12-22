package mssql_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

func classify(t *testing.T, sql string) sqlguard.Classification {
	t.Helper()
	cl, err := sqlguard.Classify("mssql", sql)
	if err != nil {
		t.Fatalf("%q: %v", sql, err)
	}
	return cl
}

// kinds returns the statement kinds in lower case, separated by spaces.
func kinds(cl sqlguard.Classification) string {
	var out []string
	for _, k := range cl.TopLevelKinds {
		out = append(out, strings.ToLower(string(k)))
	}
	return strings.Join(out, " ")
}

// T-SQL needs no semicolon between statements, so a write after a query must
// be seen without one.
func TestStatementsWithoutSemicolon(t *testing.T) {
	const query = "SELECT a FROM t"
	for _, second := range []struct{ sql, kind string }{
		{"SELECT 1", "select"},
		{"INSERT INTO users VALUES (1)", "insert"},
		{"INSERT users VALUES (1)", "insert"},
		{"UPDATE users SET a = 1", "update"},
		{"DELETE users", "delete"},
		{"DELETE FROM users", "delete"},
		{"MERGE users USING s ON 1 = 1 WHEN MATCHED THEN DELETE;", "update"},
		{"WITH c AS (SELECT 1 AS i) DELETE FROM users", "delete"},
		{"CREATE TABLE u (a int)", "create"},
		{"DROP TABLE users", "drop"},
		{"DROP TABLE IF EXISTS users", "drop"},
		{"TRUNCATE TABLE users", "truncate"},
		{"ALTER TABLE users ADD b int", "alter"},
		{"GRANT SELECT ON users TO bob", "grant"},
		{"DENY SELECT ON users TO bob", "revoke"},
		{"REVOKE SELECT ON users FROM bob", "revoke"},
		{"EXEC sp_who", "execute"},
		{"EXECUTE AS USER = 'dbo'", "execute"},
		{"BEGIN TRANSACTION", "transaction"},
		{"COMMIT", "transaction"},
		{"ROLLBACK", "transaction"},
		{"FETCH NEXT FROM c", "other"},
		{"FETCH first", "other"},
		{"LINENO 5", "other"},
		{"DECLARE @a int", "set"},
		{"SET @a = 1", "set"},
		{"USE master", "set"},
		{"IF 1 = 1 PRINT 'x'", "other other"},
		{"IF (1 = 1) PRINT 'x'", "other other"},
		{"IF EXISTS (SELECT 1) PRINT 'x'", "other other"},
		{"IF NOT EXISTS (SELECT 1) PRINT 'x'", "other other"},
		{"WHILE 1 = 1 BREAK", "other other"},
		{"BACKUP DATABASE d TO DISK = 'x'", "other"},
		{"RESTORE DATABASE d FROM DISK = 'x'", "other"},
		{"BULK INSERT users FROM 'x'", "other"},
		{"DBCC SHRINKDATABASE (d)", "other"},
		{"SHUTDOWN WITH NOWAIT", "other"},
		{"KILL 53", "other"},
		{"WAITFOR DELAY '0:0:5'", "other"},
		{"RECONFIGURE", "other"},
		{"REVERT", "other"},
		{"ADD SIGNATURE TO p BY CERTIFICATE c", "other"},

		// Statements whose first word is not reserved.
		{"THROW 50000, 'x', 1", "other"},
		{"ENABLE TRIGGER g ON users", "other"},
		{"DISABLE TRIGGER ALL ON users", "other"},
		{"RECEIVE TOP (1) * FROM q", "other"},
		{"RECEIVE * FROM q", "other"},
		{"SEND ON CONVERSATION @h MESSAGE TYPE m ('x')", "other"},
		{"SEND ON CONVERSATION (@h, @i) MESSAGE TYPE m ('x')", "other"},
		{"GET CONVERSATION GROUP @g FROM q", "other"},
		{"END CONVERSATION @h WITH CLEANUP", "other"},
		{"MOVE CONVERSATION @h TO @g", "other"},
		{"RENAME OBJECT users TO u", "other"},
		{"RENAME OBJECT::dbo.users TO u", "other"},
	} {
		for _, separator := range []string{" ", "\n", "\r", "\u00a0", "\u3000", ";", "/**/", "-- x\r"} {
			sql := query + separator + second.sql
			cl := classify(t, sql)
			if want := "select " + second.kind; kinds(cl) != want {
				t.Errorf("%q: kinds %q, want %q", sql, kinds(cl), want)
			}
			if cl.ReadOnly {
				t.Errorf("%q: ReadOnly", sql)
			}
		}
	}
}

// A word that starts a statement elsewhere can also belong to a clause.
func TestStatementWordsInsideOneStatement(t *testing.T) {
	for _, tc := range []struct{ sql, kind string }{
		{"SELECT a FROM t UNION SELECT b FROM u UNION ALL SELECT c FROM v", "select"},
		{"SELECT a FROM t EXCEPT SELECT b FROM u INTERSECT SELECT c FROM v", "select"},
		{"SELECT a FROM t ORDER BY a OFFSET 5 ROWS FETCH NEXT 5 ROWS ONLY", "select"},
		{"SELECT a FROM t INNER MERGE JOIN u ON t.i = u.i", "select"},
		{"SELECT (SELECT 1), CASE WHEN EXISTS (SELECT 1) THEN 1 END FROM t", "select"},
		{"SELECT [drop], \"delete\" FROM [update]", "select"},
		{"(SELECT 1)", "select"},
		{"((SELECT a FROM t)) UNION SELECT 1", "select"},
		{"INSERT INTO t SELECT a FROM u", "insert"},
		{"INSERT INTO t (a) (SELECT a FROM u)", "insert"},
		{"INSERT INTO t WITH (TABLOCK) SELECT a FROM u UNION SELECT 1", "insert"},
		{"INSERT INTO t VALUES (1)", "insert"},
		{"INSERT INTO t DEFAULT VALUES", "insert"},
		{"UPDATE t SET a = 1 FROM t JOIN u ON t.i = u.i", "update"},
		{"MERGE t USING u ON 1 = 1 WHEN MATCHED THEN UPDATE SET a = 1 WHEN NOT MATCHED THEN INSERT (a) VALUES (1);", "update"},
		{"DROP TABLE IF EXISTS t", "drop"},
		{"CREATE TABLE t (a int REFERENCES u ON DELETE CASCADE ON UPDATE SET NULL)", "create"},
		{"CREATE VIEW v AS SELECT a FROM t", "create"},
		{"CREATE PROCEDURE p AS DELETE FROM t SELECT 1", "create"},
		{"CREATE OR ALTER TRIGGER g ON t AFTER INSERT, UPDATE AS DELETE FROM u", "create"},
		{"ALTER FUNCTION f() RETURNS int AS BEGIN RETURN 1 END", "alter"},
		{"ALTER TABLE t ADD CONSTRAINT c FOREIGN KEY (a) REFERENCES u ON DELETE SET DEFAULT", "alter"},
		{"ALTER TABLE t ALTER COLUMN a int", "alter"},
		{"ALTER TABLE t ALTER INDEX i REBUILD", "alter"},
		{"ALTER TABLE t DROP COLUMN a", "alter"},
		{"ALTER TABLE t DROP CONSTRAINT c", "alter"},
		{"ALTER TABLE t DROP c", "alter"},
		{"ALTER TABLE t DROP INDEX i", "alter"},
		{"ALTER TABLE t SET (LOCK_ESCALATION = AUTO)", "alter"},
		{"ALTER TABLE t MERGE RANGE (10)", "alter"},
		{"ALTER PARTITION FUNCTION f() MERGE RANGE (10)", "alter"},
		{"ALTER TABLE t DISABLE TRIGGER a, b", "alter"},
		{"ALTER DATABASE d SET RECOVERY SIMPLE WITH ROLLBACK IMMEDIATE", "alter"},
		{"ALTER LOGIN l DROP CREDENTIAL c", "alter"},
		{"ALTER ROLE r DROP MEMBER m", "alter"},
		{"ALTER SECURITY POLICY p DROP FILTER PREDICATE ON t, ADD BLOCK PREDICATE f(a) ON t AFTER INSERT", "alter"},
		{"ALTER SECURITY POLICY p ALTER FILTER PREDICATE f(a) ON t", "alter"},
		{"ALTER FULLTEXT INDEX ON t START UPDATE POPULATION", "alter"},
		{"ALTER RESOURCE GOVERNOR RECONFIGURE", "alter"},
		{"GRANT SELECT, INSERT, UPDATE, DELETE, EXECUTE ON t TO bob WITH GRANT OPTION", "grant"},
		{"REVOKE GRANT OPTION FOR SELECT ON t FROM bob CASCADE", "revoke"},
		{"EXECUTE AS CALLER WITH NO REVERT", "execute"},
		{"DECLARE c CURSOR FOR SELECT a FROM t FOR UPDATE", "set"},
	} {
		if got := kinds(classify(t, tc.sql)); got != tc.kind {
			t.Errorf("%q: kinds %q, want %q", tc.sql, got, tc.kind)
		}
	}
}

// The reversibility check of pkg/engine reads the SQL of other servers here too.
// T-SQL rejects these clauses, and they must not count as a second statement.
func TestStatementWordsInClausesOfOtherServers(t *testing.T) {
	for _, tc := range []struct{ sql, kind string }{
		{"CREATE TABLE IF NOT EXISTS t (a int)", "create"},
		{"CREATE SCHEMA IF NOT EXISTS s", "create"},
		{"ALTER TABLE t ADD COLUMN IF NOT EXISTS a int", "alter"},
		{"SELECT a FROM t FETCH FIRST ROW ONLY", "select"},
		{"SELECT a FROM t FETCH FIRST 5 ROWS ONLY", "select"},
		{"SELECT a FROM t FETCH NEXT 5 ROWS WITH TIES", "select"},
		{"SELECT IF(a > 1, 'x', 'y'), if(b, 1, 2) FROM t WHERE if(a, b, c) ORDER BY if(a, 1, 2)", "select"},
		{"SELECT a FROM t FETCH FIRST (5) ROWS ONLY", "select"},
		{"SELECT a FROM t FETCH FIRST ((5) + (1)) ROW ONLY", "select"},
		{"SELECT 100 * IF(a, 1, 2), (a) * IF(a, 1, 2), a - IF(b, 1, 2) FROM t WHERE NOT IF(a, 1, 2)", "select"},
		{"SELECT CASE WHEN IF(a, 1, 2) THEN open ELSE close END FROM t HAVING IF(a, 1, 2)", "select"},
		{"SELECT DISTINCT open, close, t.open AS open FROM load JOIN backup ON a = open WHERE open > 1 AND close < 2 OR kill <> 3", "select"},
		{"UPDATE backup SET close = IF(b, 1, 2) WHERE open = 1", "update"},
		{"INSERT INTO backup VALUES (1)", "insert"},
		{"DELETE FROM backup WHERE a = 1", "delete"},
		{"CREATE TABLE backup (a int)", "create"},
		{"CREATE TABLE IF NOT EXISTS backup (a int)", "create"},
		{"ALTER TABLE t ADD COLUMN open boolean", "alter"},
		{"ALTER TABLE t RENAME open TO close", "alter"},
		{"CREATE UNIQUE INDEX dump ON backup (open)", "create"},
		{"CREATE INDEX i ON backup USING btree (open)", "create"},
		{"DROP INDEX i ON backup", "drop"},
		{"ALTER POLICY p ON backup USING (true)", "alter"},
		{"CREATE ROLE backup", "create"},
		{"DROP SCHEMA IF EXISTS backup", "drop"},
		{"DELETE FROM t WHERE CURRENT OF load", "delete"},
		{"SELECT a::open, sum(a) OVER open FROM t", "select"},
		{"SELECT a FROM load JOIN b ON load.id = open.id", "select"},
		{"SELECT a FROM t open WHERE open.a = 1", "select"},
		{"SELECT a FROM t open LEFT JOIN b ON a = 1", "select"},
		{"SELECT a open, b close FROM t", "select"},
		{"SELECT a FROM t ORDER BY lineno", "select"},
		{"SELECT a FROM t USE INDEX (i)", "select"},
		{"SELECT a FROM t USE KEY (i)", "select"},
		{"INSERT OR ROLLBACK INTO t VALUES (1)", "insert"},
		{"CREATE TABLE t AS EXECUTE p", "create"},
		{"CREATE TEMP TABLE t (a int) ON COMMIT DROP", "create"},
		{"CREATE TEMPORARY TABLE t (a int) ON COMMIT DELETE ROWS", "create"},
		{"CREATE GLOBAL TEMPORARY TABLE t (a int) ON COMMIT PRESERVE ROWS", "create"},
		{"SELECT a DIV IF(b = 0, 1, b), a MOD IF(b, 1, 2), a XOR IF(b, 1, 2), !IF(a, 1, 0) FROM t", "select"},
		{"SELECT a REGEXP IF(f(b, 1), 'x', 'y'), BINARY IF((SELECT a FROM b, c) > 0, 1, 2) FROM t", "select"},
		{"CREATE OR REPLACE TRIGGER g BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", "create"},
		{"CREATE CONSTRAINT TRIGGER g AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", "create"},
		{"CREATE OR REPLACE CONSTRAINT TRIGGER g AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", "create"},
		{"CREATE EVENT TRIGGER g ON ddl_command_start EXECUTE FUNCTION f()", "create"},
		{"CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql RETURN 1", "create"},
		{"CREATE DEFINER = u@h FUNCTION f() RETURNS int DETERMINISTIC RETURN 1", "create"},

		// A statement after such a clause is still seen.
		{"CREATE TABLE IF NOT EXISTS t (a int) DROP TABLE users", "create drop"},
		{"SELECT a FROM t FETCH FIRST ROW ONLY DELETE users", "select delete"},
		{"SELECT IF(a, 1, 2) FROM t DROP TABLE users", "select drop"},
		{"CREATE TEMP TABLE t (a int) ON COMMIT DROP DROP TABLE users", "create drop"},

		{"SELECT a FROM t FETCH FIRST (5) ROWS ONLY DROP TABLE users", "select drop"},
		{"SELECT CASE WHEN a THEN open END, CASE a WHEN 1 THEN CASE WHEN 1 = 1 THEN 1 END END DROP TABLE users", "select drop"},
		{"SELECT open FROM backup DROP TABLE users", "select drop"},
		{"UPDATE backup SET a = 1 DROP TABLE users", "update drop"},

		// The same words as statements of T-SQL.
		{"SELECT 1 IF (SELECT COUNT(*) FROM a, b) > 0 SELECT 2", "select other select"},
		{"SELECT 1 IF (1 IN (1, 2)) SELECT 2", "select other select"},
		{"SELECT 1 IF (1 = 1) SELECT f(1, 2), 3", "select other select"},
		{"CREATE EVENT SESSION s ON SERVER EXEC p", "create execute"},
		{"SELECT * OPEN c", "select other"},
		{"SELECT a, * OPEN c", "select other"},
		{"SELECT t.* OPEN c", "select other"},
		{"SELECT DISTINCT * OPEN c", "select other"},
		{"SELECT TOP 5 * OPEN c", "select other"},
		{"SELECT TOP (5) * OPEN c", "select other"},
		{"SELECT TOP ((5) + (1)) * OPEN c", "select other"},
		{"SELECT TOP 5 PERCENT WITH TIES * OPEN c", "select other"},
		{"SELECT TOP 5 WITH APPROXIMATE * OPEN c", "select other"},
		{"SELECT 1.OPEN c", "select other"},
		{"SELECT 1 OPEN c", "select other"},
		{"SELECT a FROM partition OPEN c", "select other"},
		{"SELECT a AS using OPEN c", "select other"},
		{"SELECT a FROM t rename OPEN c", "select other"},
		{"policy OPEN c", "execute other"},
		{"SELECT 1 READTEXT ..t.a 0x01 1 2", "select other"},
		{"SELECT 1 WRITETEXT .t.a 0x01 'x'", "select other"},
		{"SELECT 1 RECEIVE @a = b FROM q", "select other"},
		{"SELECT 1 EXECUTE AS USER = 'a'", "select execute"},
		{"SELECT 1 PRINT LEFT('a', 1)", "select other"},
		{"ALTER AVAILABILITY GROUP g JOIN OPEN c", "alter other"},
		{"ALTER SERVER AUDIT a REMOVE WHERE OPEN c", "alter other"},
		{"UPDATE STATISTICS t WITH INDEX OPEN c", "update other"},
		{"UPDATE STATISTICS t WITH PERSIST_SAMPLE_PERCENT = ON OPEN c", "update other"},
		{"SET NOCOUNT ON OPEN c", "set other"},
		{"open: OPEN c", "other other"},
		{"SELECT a AS [select] OPEN c", "select other"},
		{"SELECT a [from] OPEN c", "select other"},
		{"DECLARE c CURSOR FOR SELECT a FROM t FOR UPDATE OPEN c", "set other"},
		{"SET NOCOUNT ON COMMIT", "set transaction"},
		{"SET NOCOUNT ON COMMIT DELETE users", "set transaction delete"},
		{"SET NOCOUNT ON COMMIT DROP TABLE users", "set transaction drop"},
		{"CREATE DATABASE d WITH TRUSTWORTHY ON COMMIT DROP TABLE users", "create transaction drop"},
		{"SELECT a FROM t FETCH NEXT (SELECT 1)", "select other"},
	} {
		if got := kinds(classify(t, tc.sql)); got != tc.kind {
			t.Errorf("%q: kinds %q, want %q", tc.sql, got, tc.kind)
		}
	}
}

// After an ALTER, a DROP, ALTER, SET or MERGE can be a clause or a statement.
func TestStatementsAfterAlter(t *testing.T) {
	for _, tc := range []struct{ sql, kind string }{
		{"ALTER TABLE t ADD a int ALTER TABLE users ADD b int", "alter alter"},
		{"ALTER TABLE t ADD a int DROP TABLE users", "alter drop"},
		{"ALTER TABLE t ADD a int DROP INDEX i ON users", "alter drop"},
		{"ALTER TABLE t ADD a int DROP INDEX users.i", "alter drop"},
		{"ALTER TABLE t ADD a int DROP INDEX IF EXISTS i ON users", "alter drop"},
		{"ALTER TABLE t ADD a int ALTER INDEX i ON users REBUILD", "alter alter"},
		{"ALTER TABLE t ADD a int DROP COLUMN MASTER KEY k", "alter drop"},
		{"ALTER TABLE t ADD a int DROP CREDENTIAL c", "alter drop"},
		{"ALTER TABLE t ADD a int DROP EVENT SESSION s ON SERVER", "alter drop"},
		{"ALTER TABLE t ADD a int DISABLE TRIGGER g ON users", "alter other"},
		{"ALTER TABLE t ADD a int SET NOCOUNT ON", "alter set"},
		{"ALTER DATABASE d SET ONLINE SET NOCOUNT ON", "alter set"},
		{"ALTER DATABASE d COLLATE c SET @a = 1", "alter set"},
		{"ALTER TABLE t ADD a int MERGE users USING s ON 1 = 1 WHEN MATCHED THEN DELETE;", "alter update"},
		{"ALTER TABLE t MERGE RANGE (1) MERGE users USING s ON 1 = 1 WHEN MATCHED THEN DELETE;", "alter update"},
		{"UPDATE STATISTICS t SET NOCOUNT ON", "update set"},
		{"UPDATE t SET a = 1 SET @b = 2", "update set"},
	} {
		if got := kinds(classify(t, tc.sql)); got != tc.kind {
			t.Errorf("%q: kinds %q, want %q", tc.sql, got, tc.kind)
		}
	}
}

// INTO is reserved in T-SQL, so it creates a table at any depth of a query.
func TestSelectIntoInParentheses(t *testing.T) {
	for _, sql := range []string{
		"SELECT * INTO copy FROM users",
		"(SELECT * INTO copy FROM users)",
		"((SELECT * INTO copy FROM users))",
		"SELECT 1 (SELECT * INTO copy FROM users)",
		"SELECT 0xINTO copy FROM users",
		"SELECT 1eINTO copy FROM users",
		"SELECT £1INTO copy FROM users",
	} {
		cl := classify(t, sql)
		if kinds(cl) != "create" || cl.ReadOnly {
			t.Errorf("%q: kinds %q, ReadOnly = %v", sql, kinds(cl), cl.ReadOnly)
		}
		if !slices.Contains(cl.Tables, "copy") || !slices.Contains(cl.Tables, "users") {
			t.Errorf("%q: tables %q", sql, cl.Tables)
		}
	}
}

// The first statement of a batch can call a procedure without EXEC.
// A server rejects a batch with a missing parenthesis. The position of the
// statements in it is unknown, so it must not be reported as a read.
func TestUnbalancedParentheses(t *testing.T) {
	for _, sql := range []string{
		"(SELECT 1 DELETE FROM t",
		"SELECT f(1 DROP TABLE t",
		"SELECT 1) DROP TABLE t",
		"SELECT (1; DROP TABLE t",
		"SELECT 1; SELECT (2",
		"SELECT )1(",
		"SELECT (1\nGO\nDROP TABLE t",
	} {
		if cl, err := sqlguard.Classify("mssql", sql); err == nil {
			t.Errorf("%q: got %+v, want an error", sql, cl)
		}
	}
	for _, sql := range []string{
		"SELECT ')'",
		"SELECT [)] FROM t",
		"SELECT 1 -- )",
		"SELECT 1 /* ( */",
		"SELECT ((1))",
	} {
		if cl := classify(t, sql); !cl.ReadOnly {
			t.Errorf("%q: got %+v, want a read", sql, cl)
		}
	}
}

// OPENROWSET separates the server, the user and the password with semicolons.
func TestSemicolonBetweenArguments(t *testing.T) {
	for _, sql := range []string{
		"SELECT a FROM OPENROWSET('p', 's';'u';'w', 'SELECT 1') AS x",
		"SELECT a FROM OPENROWSET('p', N's' ; N'u' ; N'w', 'SELECT 1') AS x",
	} {
		if cl := classify(t, sql); kinds(cl) != "select" {
			t.Errorf("%q: got %q, want one select", sql, kinds(cl))
		}
		if cl := classify(t, sql+"; DELETE FROM t"); kinds(cl) != "select delete" {
			t.Errorf("%q with a DELETE: got %q", sql, kinds(cl))
		}
	}
	for _, sql := range []string{
		"SELECT 'a'; DELETE FROM t",
		"SELECT 'a';DELETE FROM t WHERE b = 'x'",
		"SELECT 'a'; N DELETE FROM t",
	} {
		if cl := classify(t, sql); !strings.Contains(kinds(cl), "delete") {
			t.Errorf("%q: got %q, want a delete", sql, kinds(cl))
		}
	}
}

func TestProcedureCallWithoutExec(t *testing.T) {
	for _, sql := range []string{
		"sp_rename 'users', 'u'",
		"[dbo].[wipe] @all = 1",
		"master..xp_cmdshell 'dir'",
		"SELECT 1\nGO\nsp_who",
	} {
		cl := classify(t, sql)
		if !strings.HasSuffix(kinds(cl), "execute") || !cl.UsesDynamicSQL || cl.ReadOnly {
			t.Errorf("%q: kinds %q, UsesDynamicSQL = %v, ReadOnly = %v",
				sql, kinds(cl), cl.UsesDynamicSQL, cl.ReadOnly)
		}
	}
	for _, sql := range []string{"again: SELECT 1", "PRINT 'x'", "ENABLE TRIGGER g ON t", "RENAME OBJECT t TO u"} {
		if cl := classify(t, sql); cl.UsesDynamicSQL || cl.ReadOnly {
			t.Errorf("%q: UsesDynamicSQL = %v, ReadOnly = %v", sql, cl.UsesDynamicSQL, cl.ReadOnly)
		}
	}
}

// A linked-server name can leave out the database and the schema.
func TestLinkedServerNameWithEmptyParts(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want bool
	}{
		{"SELECT * FROM srv...users", true},
		{"SELECT * FROM srv.db..users", true},
		{"SELECT * FROM srv..dbo.users", true},
		{"SELECT * FROM [srv]...[users]", true},
		{"SELECT * FROM db..users", false},
		{"SELECT * FROM db.dbo.users", false},
		{"SELECT a.b, c.d FROM dbo.users", false},
	} {
		if cl := classify(t, tc.sql); cl.UsesProgram != tc.want {
			t.Errorf("%q: UsesProgram = %v, want %v", tc.sql, cl.UsesProgram, tc.want)
		}
	}
}

// WITH can also hold XML namespaces and a change-tracking context.
func TestWithContext(t *testing.T) {
	const ns = "WITH XMLNAMESPACES ('u' AS x, DEFAULT N'v')"
	for _, tc := range []struct {
		sql, kind string
		readOnly  bool
	}{
		{ns + " SELECT a FROM t", "select", true},
		{ns + ", c AS (SELECT a FROM t) SELECT * FROM c", "select", true},
		{ns + ", c AS (DELETE FROM t OUTPUT deleted.a) SELECT * FROM c", "select", false},
		{ns + " DELETE FROM t", "delete", false},
		{ns + " SELECT a INTO u FROM t", "create", false},
		{"SELECT 1; " + ns + " DELETE FROM t", "select delete", false},
		{"WITH CHANGE_TRACKING_CONTEXT (0x01) UPDATE t SET a = 1", "update", false},
		{"WITH CHANGE_TRACKING_CONTEXT (@c), c AS (SELECT 1 AS i) DELETE FROM t", "delete", false},
	} {
		cl := classify(t, tc.sql)
		if kinds(cl) != tc.kind || cl.ReadOnly != tc.readOnly {
			t.Errorf("%q: kinds %q, ReadOnly = %v", tc.sql, kinds(cl), cl.ReadOnly)
		}
		if slices.Contains(cl.Functions, "xmlnamespaces") {
			t.Errorf("%q: functions %q", tc.sql, cl.Functions)
		}
	}
	for _, sql := range []string{
		"WITH XMLNAMESPACES SELECT 1",
		"WITH XMLNAMESPACES () SELECT 1",
		"WITH XMLNAMESPACES ('u') SELECT 1",
		"WITH XMLNAMESPACES ('u' AS) SELECT 1",
		"WITH XMLNAMESPACES ('u' AS x SELECT 1",
		"WITH XMLNAMESPACES (DELETE FROM t) SELECT 1",
		"WITH XMLNAMESPACES ('u' AS x)",
		"WITH XMLNAMESPACES ('u' AS x),",
		"WITH XMLNAMESPACES ('u' AS x), SELECT 1",
		"WITH CHANGE_TRACKING_CONTEXT () SELECT 1",
		"WITH CHANGE_TRACKING_CONTEXT (DELETE FROM t) SELECT 1",
	} {
		if cl, err := sqlguard.Classify("mssql", sql); err == nil {
			t.Errorf("%q: no error; %+v", sql, cl)
		}
	}
}

func TestTables(t *testing.T) {
	for _, tc := range []struct{ sql, tables string }{
		// Names.
		{"SELECT * FROM master..sysobjects", "master..sysobjects"},
		{"SELECT * FROM srv.db..users", "srv.db..users"},
		{"SELECT * FROM [My Table], \"other\"", "my table|other"},
		{"SELECT * FROM #tmp, users", "#tmp|users"},

		// Hints and functions.
		{"SELECT * FROM users WITH (NOLOCK), t", "users|t"},
		{"SELECT * FROM users (NOLOCK), t", "users|t"},
		{"SELECT * FROM users u (NOLOCK) JOIN t (HOLDLOCK, ROWLOCK) ON 1 = 1", "users|t"},
		{"SELECT * FROM fn_users(1) f, t", "t"},
		{"SELECT * FROM t CROSS APPLY users", "t|users"},
		{"SELECT * FROM t OUTER APPLY (SELECT * FROM users) x", "t|users"},
		{"SELECT * FROM t FOR SYSTEM_TIME FROM @a TO @b, users", "t|users"},
		{"SELECT * FROM t PIVOT (SUM(a) FOR b IN ([1], [2])) p, users", "t|users"},
		{"SELECT * FROM PREDICT(MODEL = @m, DATA = users AS d) WITH (s float) AS p", "users"},
		{"SELECT * FROM VECTOR_SEARCH(TABLE = users AS u, COLUMN = c, SIMILAR_TO = @v, METRIC = 'cosine', TOP_N = 5) s", "users"},

		// Targets, with and without INTO or FROM.
		{"INSERT users VALUES (1)", "users"},
		{"INSERT TOP (5) INTO users SELECT * FROM t", "users|t"},
		{"DELETE users", "users"},
		{"DELETE TOP (5) FROM users", "users"},
		{"DELETE TOP (5) PERCENT users", "users"},
		{"DELETE TOP (SELECT COUNT(*) FROM t) FROM users", "t|users"},
		{"DELETE u FROM users u", "users"},
		{"DELETE FROM u FROM users AS u JOIN t ON 1 = 1", "users|t"},
		{"DELETE users FROM t", "users|t"},
		{"DELETE FROM users OUTPUT deleted.a INTO log WHERE a = 1", "users|log"},
		{"UPDATE users SET a = 1", "users"},
		{"UPDATE u SET a = 1 FROM users u", "users"},
		{"UPDATE u SET a = 1 FROM t JOIN users AS u ON t.i = u.i", "t|users"},
		{"UPDATE users SET a = 1 FROM t", "users|t"},
		{"MERGE INTO users AS u USING t ON 1 = 1 WHEN MATCHED THEN UPDATE SET a = 1 OUTPUT inserted.a INTO log;", "users|t|log"},
		{"MERGE users USING (SELECT * FROM t) s ON 1 = 1 WHEN NOT MATCHED THEN INSERT (a) VALUES (1);", "users|t"},
		{"SELECT 1 DELETE users", "users"},

		// Definitions and permissions.
		{"ALTER TABLE users SWITCH TO t", "users|t"},
		{"ALTER TABLE users SWITCH PARTITION 1 TO t PARTITION 2", "users|t"},
		{"ALTER TABLE users MERGE RANGE (10)", "users"},
		{"ENABLE TRIGGER g ON users", "users"},
		{"DISABLE TRIGGER g, h ON users", "users"},
		{"CREATE INDEX i ON users (a)", "users"},
		{"UPDATE STATISTICS users", "users"},
		{"GRANT SELECT ON users TO bob", "users"},
		{"GRANT SELECT ON OBJECT::dbo.users TO bob", "dbo.users"},
		{"GRANT SELECT (a, b) ON users TO bob", "users"},

		// A CTE is visible in its own query, in later CTEs and in its statement.
		{"WITH c AS (SELECT * FROM users) SELECT * FROM c", "users"},
		{"WITH c AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM c) SELECT * FROM c", ""},
		{"WITH a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM users SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM dbo.users", "dbo.users"},
		{"WITH c AS (SELECT * FROM users) DELETE FROM c", "users"},
		{"WITH c AS (SELECT * FROM users) UPDATE c SET a = 1", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * INTO users FROM t", "users|t"},
	} {
		got := classify(t, tc.sql).Tables
		want := strings.Split(tc.tables, "|")
		if tc.tables == "" {
			want = nil
		}
		got = slices.Clone(got)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%q: tables %q, want %q", tc.sql, got, want)
		}
	}
}
