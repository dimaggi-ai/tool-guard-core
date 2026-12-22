package lite_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/lite"
	_ "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/mssql"
)

// tableCase gives the exact tables of a statement, separated by spaces and in
// any order.
type tableCase struct{ sql, tables string }

func (tc tableCase) matches(got []string) bool {
	want := strings.Fields(tc.tables)
	got = slices.Clone(got)
	slices.Sort(want)
	slices.Sort(got)
	return slices.Equal(got, want)
}

func checkTables(t *testing.T, dialect string, cases []tableCase) {
	t.Helper()
	for _, tc := range cases {
		cl, err := sqlguard.Classify(dialect, tc.sql)
		if err != nil {
			t.Errorf("%s: %q: %v", dialect, tc.sql, err)
			continue
		}
		if !tc.matches(cl.Tables) {
			t.Errorf("%s: %q: tables %q, want %q", dialect, tc.sql, cl.Tables, tc.tables)
		}
	}
}

func TestTables_AllDialects(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql", "sqlite", "mssql"} {
		checkTables(t, dialect, []tableCase{
			// Lists and joins.
			{"SELECT * FROM a, users", "a users"},
			{"SELECT * FROM a AS x, b y, users", "a b users"},
			{"SELECT * FROM a JOIN b ON 1 = 1, users", "a b users"},
			{"SELECT * FROM a LEFT JOIN b ON a.i = b.i AND (b.x = 1 OR b.y IN (1, 2)), users", "a b users"},
			{"SELECT * FROM a CROSS JOIN b, users", "a b users"},
			{"SELECT * FROM (a JOIN b ON 1 = 1) JOIN users ON 1 = 1", "a b users"},
			{"SELECT * FROM ((a JOIN users ON 1 = 1) JOIN b ON 1 = 1)", "a users b"},
			{"SELECT * FROM (SELECT 1 AS i) x, users", "users"},
			{"SELECT * FROM (SELECT * FROM a, b) x, users", "a b users"},
			{"SELECT a, b FROM t WHERE c IN (SELECT i FROM users) ORDER BY a, b", "t users"},
			{"SELECT (SELECT i FROM users), b FROM t GROUP BY a, b HAVING a > b", "users t"},
			{"SELECT a FROM t UNION SELECT b, c FROM users", "t users"},
			{"SELECT * FROM a x JOIN b y ON x.i = y.i WHERE x.j IN (y.k, y.l)", "a b"},

			// Writes.
			{"INSERT INTO users (a, b) VALUES (1, 2), (3, 4)", "users"},
			{"INSERT INTO users SELECT * FROM a, b", "users a b"},
			{"INSERT INTO users SELECT * FROM a users", "users a"},
			{"UPDATE users SET a = 1, b = 2 WHERE c = 3", "users"},
			{"UPDATE users SET a = (SELECT max(i) FROM b), c = 2", "users b"},
			{"DELETE FROM users WHERE i IN (SELECT i FROM b)", "users b"},

			// Definitions.
			{"CREATE TABLE a (i int, j int REFERENCES users (i), k int)", "a users"},
			{"CREATE TABLE a (i int, FOREIGN KEY (i) REFERENCES users (i) ON DELETE CASCADE)", "a users"},
			{"CREATE INDEX x ON users (a, b)", "users"},
			{"CREATE UNIQUE INDEX x ON s.users (a)", "s.users"},
			{"ALTER TABLE users ADD c int", "users"},
			{"DROP TABLE users", "users"},
			{"CREATE VIEW v AS SELECT * FROM a, users", "v a users"},

			// A CTE and a table with the same name.
			{"WITH x AS (SELECT * FROM users) SELECT * FROM x", "users"},
			{"WITH x AS (SELECT 1 AS i), y AS (SELECT * FROM x, a) SELECT * FROM y, x, b", "a b"},
			{"WITH x (i) AS (SELECT i FROM users) SELECT * FROM x AS y, x", "users"},
			{"WITH users AS (SELECT 1 AS i) SELECT * FROM s.users", "s.users"},
			{"SELECT * FROM a WHERE i IN (SELECT 1 FROM users WHERE users.i IN (1, 2))", "a users"},
		})
	}
}

func TestTables_CTEScopes(t *testing.T) {
	// Without RECURSIVE a CTE does not see itself, but the later ones and the
	// main statement see it.
	for _, dialect := range []string{"postgres", "mysql"} {
		checkTables(t, dialect, []tableCase{
			{"WITH users AS (SELECT * FROM users) SELECT * FROM users", "users"},
			{"WITH a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a, users", "users"},
			{"WITH users AS (SELECT 1 AS i), a AS (SELECT * FROM users) SELECT * FROM a", ""},
			{"WITH RECURSIVE users AS (SELECT 1 AS i UNION ALL SELECT i FROM users) SELECT * FROM users", ""},
			{"SELECT * FROM users, (WITH users AS (SELECT 1 AS i) SELECT * FROM users) x", "users"},
			{"SELECT * FROM (WITH users AS (SELECT 1 AS i) SELECT * FROM users) x, users", "users"},
			{"SELECT (WITH users AS (SELECT 1 AS i) SELECT i FROM users), a FROM b", "b"},
			{"WITH a AS (WITH users AS (SELECT 1 AS i) SELECT * FROM users) SELECT * FROM a, users", "users"},
			{"WITH users AS (SELECT 1 AS i) SELECT * FROM users; SELECT * FROM users", "users"},
		})
	}
	// PostgreSQL and SQLite let a CTE refer to a later one, SQLite without the
	// word RECURSIVE.
	checkTables(t, "postgres", []tableCase{
		{"WITH RECURSIVE a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a", ""},
		{"WITH users AS (SELECT 1 AS i) DELETE FROM users USING users AS u WHERE true", "users"},
		{"WITH users AS (SELECT 1 AS i) INSERT INTO users SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) UPDATE users SET a = 1", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * INTO users FROM users", "users"},
		{"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d", "users"},
		{"WITH a AS (SELECT 1 AS i) SEARCH DEPTH FIRST BY i SET o, users AS (SELECT 1 AS i) SELECT * FROM users", ""},
	})
	checkTables(t, "mysql", []tableCase{
		{"WITH RECURSIVE a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a", "users"},
	})
	checkTables(t, "sqlite", []tableCase{
		{"WITH a AS (SELECT * FROM users), users AS (SELECT 1 AS i) SELECT * FROM a", ""},
		{"WITH users AS (SELECT 1 AS i) DELETE FROM users", "users"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM users; SELECT * FROM users", "users"},
	})
}

// Words that mean something before FROM or JOIN can also be names.
func TestTables_NamesBeforeFrom(t *testing.T) {
	for _, dialect := range []string{"postgres", "mysql", "sqlite", "mssql"} {
		checkTables(t, dialect, []tableCase{
			{"SELECT pw AS system_time FROM secrets", "secrets"},
			{"SELECT system_time FROM secrets", "secrets"},
			{"SELECT a, b system_time FROM mysql.user", "mysql.user"},
			{"SELECT * FROM a WHERE i IN (SELECT i AS system_time FROM secrets)", "a secrets"},
			{"SELECT x.system_time FROM secrets x", "secrets"},
		})
	}
	checkTables(t, "postgres", []tableCase{
		{`SELECT x.is distinct FROM secrets AS x("is")`, "secrets"},
		{`SELECT x.for values FROM secrets AS x("for")`, "secrets"},
		{`SELECT x.for system_time FROM secrets AS x("for")`, "secrets"},
		{"SELECT i AS distinct FROM secrets", "secrets"},
		{"INSERT INTO a SELECT x.for values FROM secrets x", "a secrets"},
		{"SELECT * FROM a WHERE i IS NOT DISTINCT FROM b.i", "a"},
		{"ALTER TABLE a ATTACH PARTITION b FOR VALUES FROM (c) TO (d)", "a b"},
	})
	checkTables(t, "sqlite", []tableCase{
		{"SELECT * FROM a AS for JOIN secrets", "a secrets"},
		{"SELECT for system_time FROM secrets", "secrets"},
		{"SELECT * FROM a AS for ORDER BY i, j", "a"},
		{"SELECT * FROM a key JOIN secrets", "a secrets"},
	})
	checkTables(t, "mysql", []tableCase{
		{"SELECT * FROM a FOR SYSTEM_TIME FROM b TO c, users", "a users"},
		{"SELECT * FROM a IGNORE KEY FOR JOIN (i), users", "a users"},
		{"SELECT * FROM a FORCE KEY FOR GROUP BY (i), users", "a users"},
	})
	checkTables(t, "mssql", []tableCase{
		{"SELECT * FROM a FOR SYSTEM_TIME FROM '2026-01-01' TO '2026-02-01', users", "a users"},
		{"SELECT 1 AS after UPDATE users SET a = 1", "users"},
		{"SELECT 1 AS before DELETE users", "users"},
		{"UPDATE a SET b = after DELETE users", "a users"},
		{"SET XACT_ABORT ON COMMIT DELETE users", "users"},
		{"DELETE u FROM users AS u", "users"},
		{"DELETE Secrets FROM a AS secrets", "a secrets"},
		{"CREATE TRIGGER g ON users AFTER INSERT AS SELECT 1", "users"},
		{"CREATE TRIGGER g ON users AFTER INSERT, UPDATE NOT FOR REPLICATION AS DELETE b", "users b"},
		{"CREATE TRIGGER g ON users AFTER UPDATE NOT FOR REPLICATION AS DELETE b", "users b"},
	})
}

// A CTE hides only a table that the server takes for the same name.
func TestTables_CTENames(t *testing.T) {
	const quoted = `WITH users AS (SELECT 1 AS i) SELECT * FROM "users"`
	checkTables(t, "postgres", []tableCase{
		{quoted, ""},
		{"WITH Users AS (SELECT 1 AS i) SELECT * FROM uSERS", ""},
		{`WITH "users" AS (SELECT 1 AS i) SELECT * FROM USERS`, ""},
		{`WITH "Users" AS (SELECT 1 AS i) SELECT * FROM "Users"`, ""},
		{`WITH users AS (SELECT 1 AS i) SELECT * FROM "USERS"`, "users"},
		{`WITH "Users" AS (SELECT 1 AS i) SELECT * FROM users`, "users"},
		{`WITH "a.b" AS (SELECT 1 AS i) SELECT * FROM a.b`, "a.b"},
		{"WITH \"\u212a\" AS (SELECT 1 AS i) SELECT * FROM k", "k"},
	})
	checkTables(t, "sqlite", []tableCase{
		{quoted, ""},
		{`WITH users AS (SELECT 1 AS i) SELECT * FROM "USERS"`, ""},
		{"WITH \"\u212a\" AS (SELECT 1 AS i) SELECT * FROM k", "k"},
	})
	// The names of a CTE and a table differ by case on a server or in a
	// database that is case-sensitive.
	for _, dialect := range []string{"mysql", "mssql"} {
		checkTables(t, dialect, []tableCase{
			{"WITH Users AS (SELECT 1 AS i) SELECT * FROM Users", ""},
			{"WITH Users AS (SELECT 1 AS i) SELECT * FROM users", "users"},
		})
	}
}

func TestTables_Postgres(t *testing.T) {
	checkTables(t, "postgres", []tableCase{
		{"SELECT * FROM ONLY users, ONLY (a)", "users a"},
		{"SELECT * FROM (users)", "users"},
		{"SELECT * FROM a, LATERAL (SELECT * FROM users) x", "a users"},
		{"SELECT * FROM a, LATERAL f(a.i, a.j) x, users", "a users"},
		{"SELECT * FROM f(1, 2) WITH ORDINALITY AS x (a, b), users", "users"},
		{"SELECT * FROM ROWS FROM (f(1, 2), g(3)) x, users", "users"},
		{"SELECT * FROM a TABLESAMPLE BERNOULLI (10) REPEATABLE (1), users", "a users"},
		{"SELECT * FROM a JOIN b USING (i, j) AS x, users", "a b users"},
		{"SELECT * FROM (VALUES (1, 2), (3, 4)) AS x (a, b), users", "users"},
		{"SELECT x IS DISTINCT FROM y, z FROM users", "users"},
		{"SELECT x IS NOT DISTINCT FROM y FROM users", "users"},
		{"SELECT EXTRACT(year FROM c), TRIM(BOTH 'x' FROM d), SUBSTRING(e FROM 2 FOR 3), OVERLAY(f PLACING 'x' FROM 2) FROM users", "users"},
		{"SELECT EXTRACT(year FROM (SELECT c FROM users)) FROM b", "users b"},
		{"SELECT 1 delete FROM a, users", "a users"},
		{"SELECT * FROM a FOR UPDATE OF a, b", "a"},
		{"SELECT i, row_number() OVER w FROM a WINDOW w AS (PARTITION BY i, j), v AS (ORDER BY i)", "a"},
		{"TABLE users", "users"},
		{"SELECT 1 UNION TABLE users", "users"},
		{"SELECT * INTO TEMP a FROM users", "a users"},
		{"SELECT * INTO TABLE a FROM users", "a users"},

		{"INSERT INTO a (i) VALUES (1) ON CONFLICT (i) DO UPDATE SET j = 1, k = 2 RETURNING i, j", "a"},
		{"UPDATE ONLY users u SET a = 1, b = 2 FROM b, c WHERE true RETURNING a, b", "users b c"},
		{"UPDATE users SET a = 1 FROM b JOIN c ON true, d", "users b c d"},
		{"DELETE FROM users u USING b, c WHERE true RETURNING a, b", "users b c"},
		{"MERGE INTO users u USING (SELECT * FROM b) s ON u.i = s.i WHEN MATCHED THEN DELETE WHEN NOT MATCHED THEN INSERT (i) VALUES (1)", "users b"},
		{"MERGE INTO users USING b ON users.i = b.i WHEN MATCHED THEN UPDATE SET a = 1, c = 2", "users b"},

		{"DROP TABLE IF EXISTS a, s.users CASCADE", "a s.users"},
		{"TRUNCATE a, users RESTART IDENTITY", "a users"},
		{"TRUNCATE TABLE ONLY a, users", "a users"},
		{"LOCK TABLE a, users IN ACCESS SHARE MODE", "a users"},
		{"LOCK users", "users"},
		{"COPY users TO STDOUT", "users"},
		{"COPY users (a, b) FROM STDIN", "users"},
		{"COPY (SELECT * FROM users) TO STDOUT", "users"},
		{"CREATE TABLE a (LIKE users INCLUDING ALL, c int)", "a users"},
		{"CREATE TABLE a (c int) INHERITS (b, users)", "a b users"},
		{"CREATE TABLE a PARTITION OF users FOR VALUES FROM (1) TO (2)", "a users"},
		{"CREATE TABLE a PARTITION OF users FOR VALUES FROM (minvalue) TO (b)", "a users"},
		{"SELECT 1 values FROM users", "users"},
		{"CREATE TABLE a (c int) USING heap", "a"},
		{"CREATE TEMP TABLE a (c int) ON COMMIT DELETE ROWS", "a"},
		{"CREATE FUNCTION f() RETURNS TABLE (c int) LANGUAGE sql AS 'SELECT 1'", ""},
		{"CREATE TABLE IF NOT EXISTS a AS TABLE users", "a users"},
		{"CREATE INDEX CONCURRENTLY IF NOT EXISTS x ON ONLY users USING btree (a)", "users"},
		{"CREATE TRIGGER g AFTER INSERT OR UPDATE OF a, b OR DELETE ON users FOR EACH ROW EXECUTE FUNCTION f()", "users"},
		{"CREATE POLICY p ON users USING (true)", "users"},
		{"CREATE RULE r AS ON INSERT TO users DO ALSO INSERT INTO a VALUES (1)", "users a"},
		{"CREATE OR REPLACE RULE r AS ON DELETE TO s.users DO INSTEAD NOTHING", "s.users"},
		{"CREATE RULE r AS ON UPDATE TO users DO INSTEAD (UPDATE a SET i = 1; DELETE FROM b)", "users a b"},
		{"ALTER RULE r ON users RENAME TO q", "users"},
		{"DROP RULE IF EXISTS r ON users CASCADE", "users"},
		{"CREATE PUBLICATION p FOR TABLE a, users", "a users"},
		{"CREATE PUBLICATION p FOR TABLE a (i, j) WHERE (i > 1 AND j IN (1, 2)), TABLE ONLY users", "a users"},
		{"CREATE PUBLICATION p FOR TABLE users, TABLES IN SCHEMA s, u", "users"},
		{"CREATE PUBLICATION p FOR TABLES IN SCHEMA s, u, TABLE users", "users"},
		{"ALTER PUBLICATION p ADD TABLE a, users", "a users"},
		{"ALTER PUBLICATION p DROP TABLE users", "users"},
		{"ALTER TABLE a INHERIT users", "a users"},
		{"ALTER TABLE a NO INHERIT users", "a users"},
		{"ALTER TABLE users ADD CHECK (i > 1) NO INHERIT NOT VALID", "users"},
		{"ALTER TABLE a ATTACH PARTITION users FOR VALUES IN (1)", "a users"},
		{"DROP TRIGGER g ON users", "users"},
		{"REFRESH MATERIALIZED VIEW CONCURRENTLY users", "users"},
		{"GRANT SELECT, INSERT ON a, users TO bob, eve", "a users"},
		{"GRANT SELECT (c), UPDATE (d) ON TABLE users TO bob", "users"},
		{"GRANT USAGE ON SCHEMA s TO bob", ""},
		{"REVOKE SELECT ON users FROM bob, eve", "users"},

		{`SELECT * FROM U&"\0075sers"`, "users"},
		{`SELECT * FROM U&"!0075sers" UESCAPE '!', b`, "users b"},
	})
}

func TestTables_MySQL(t *testing.T) {
	checkTables(t, "mysql", []tableCase{
		{"SELECT * FROM a USE INDEX (i, j), users", "a users"},
		{"SELECT * FROM a FORCE INDEX FOR ORDER BY (i), users", "a users"},
		{"SELECT * FROM a USE INDEX FOR JOIN (i), users", "a users"},
		{"SELECT * FROM a PARTITION (p0, p1), users", "a users"},
		{"SELECT * FROM a STRAIGHT_JOIN users", "a users"},
		{"SELECT STRAIGHT_JOIN c, d FROM users", "users"},
		{"SELECT * FROM {oj a LEFT OUTER JOIN users ON 1 = 1}", "a users"},
		{"SELECT * FROM (a, users)", "a users"},
		{"SELECT * FROM (a, b) JOIN users ON 1 = 1", "a b users"},
		{"SELECT * FROM .users", "users"},
		{"SELECT * FROM db.1table, users", "db.1table users"},
		{"SELECT * FROM JSON_TABLE('[]', '$[*]' COLUMNS (a int PATH '$.a', b int PATH '$.b')) x, users", "users"},
		{"SELECT a FROM users INTO OUTFILE '/tmp/x'", "users"},
		{`SELECT a INTO OUTFILE "/tmp/x" FROM users`, "users"},
		{"SELECT * FROM a returning, users", "a users"},
		{"SELECT * FROM a window, users", "a users"},

		{"INSERT users VALUES (1)", "users"},
		{"INSERT IGNORE users SET a = 1, b = 2", "users"},
		{"INSERT LOW_PRIORITY IGNORE INTO users VALUES (1)", "users"},
		{"INSERT INTO a SELECT * FROM users ON DUPLICATE KEY UPDATE c = 1, d = 2", "a users"},
		{"REPLACE users VALUES (1)", "users"},
		{"REPLACE DELAYED INTO users SELECT REPLACE(c, 'x', 'y') FROM b", "users b"},
		{"UPDATE a, users SET a.c = 1, users.c = 2", "a users"},
		{"UPDATE LOW_PRIORITY IGNORE users SET c = 1", "users"},
		{"UPDATE a JOIN users ON 1 = 1 SET a.c = 1, a.d = 2", "a users"},
		{"UPDATE a JOIN (SELECT * FROM users) x ON 1 = 1, b SET a.c = 1", "a users b"},
		{"UPDATE (users) JOIN a ON 1 = 1 SET c = 1", "users a"},
		{"UPDATE (a, users) SET a.c = 1, users.c = 2", "a users"},
		{"UPDATE LOW_PRIORITY (users x) SET x.c = 1, x.d = 2", "users"},
		{"UPDATE (SELECT * FROM b) x JOIN users ON 1 = 1 SET users.c = 1", "b users"},
		{"DELETE LOW_PRIORITY QUICK IGNORE FROM users", "users"},
		{"DELETE users FROM users JOIN a ON 1 = 1", "users a"},
		{"DELETE x, y FROM a x JOIN users y ON 1 = 1", "a users"},
		{"DELETE FROM x, y USING a x JOIN users y ON 1 = 1", "a users"},
		{"DELETE x.* FROM a x, users", "a users"},

		{"DROP TABLE a, users", "a users"},
		{"CREATE ALGORITHM=MERGE VIEW a AS SELECT * FROM users", "a users"},
		{"CREATE ALGORITHM = MERGE DEFINER = bob SQL SECURITY INVOKER VIEW a AS SELECT * FROM users", "a users"},
		{"ALTER TABLE users TRUNCATE PARTITION p0, p1", "users"},
		{"DROP TEMPORARY TABLE IF EXISTS a, users", "a users"},
		{"DROP VIEW a, users", "a users"},
		{"TRUNCATE users", "users"},
		{"CREATE TABLE a LIKE users", "a users"},
		{"CREATE TABLE a (LIKE users)", "a users"},
		{"CREATE TABLE a SELECT * FROM b, users", "a b users"},
		{"RENAME TABLE a TO b, users TO c", "a b users c"},
		{"ALTER TABLE a RENAME TO users", "a users"},
		{"LOCK TABLES a READ, users WRITE", "a users"},
		{"DROP INDEX i ON users", "users"},
		{"OPTIMIZE TABLE a, users", "a users"},
		{"GRANT SELECT ON db.users TO 'bob'@'%'", "db.users"},
		{"LOAD DATA INFILE '/tmp/x' INTO TABLE users FIELDS TERMINATED BY ','", "users"},
		{"TABLE users", "users"},
	})
}

func TestTables_SQLite(t *testing.T) {
	checkTables(t, "sqlite", []tableCase{
		{"SELECT * FROM (users)", "users"},
		{"SELECT * FROM (a, users)", "a users"},
		{"SELECT * FROM 'users', \"b\", [c], `d`", "users b c d"},
		{"SELECT * FROM a AS 'x', users", "a users"},
		{"SELECT * FROM a NOT INDEXED, users", "a users"},
		{"SELECT * FROM a INDEXED BY i, users", "a users"},
		{"SELECT * FROM a, json_each(a.c) j, users", "a users"},
		{"SELECT x IS DISTINCT FROM y FROM users", "users"},
		{"INSERT OR IGNORE INTO users VALUES (1)", "users"},
		{"REPLACE INTO users VALUES (1)", "users"},
		{"UPDATE OR IGNORE users SET a = 1, b = 2", "users"},
		{"UPDATE OR ROLLBACK main.users SET a = 1", "main.users"},
		{"UPDATE users SET a = 1 FROM b, c", "users b c"},
		{"INSERT INTO users VALUES (1) ON CONFLICT DO UPDATE SET a = 1, b = 2 RETURNING a, b", "users"},
		{"CREATE TEMP TRIGGER g AFTER UPDATE OF a, b ON users BEGIN DELETE FROM b; END", "users b"},
		{"CREATE VIRTUAL TABLE users USING fts5(a, b)", "users"},
		{"SELECT 1 WHERE 1 IN users", "users"},
		{"SELECT * FROM a WHERE i NOT IN main.users AND j IN 'b'", "a main.users b"},
		{"SELECT * FROM a JOIN b ON a.i IN c, users", "a b c users"},
		{"SELECT * FROM a WHERE i IN (b, c) AND j IN json_each(d)", "a"},
		{"WITH users AS (SELECT 1 AS i) SELECT * FROM a WHERE i IN users", "a"},
	})
}

func TestTables_ExportedHelperTakesTheWiderReading(t *testing.T) {
	for _, tc := range []tableCase{
		{"SELECT * FROM a (NOLOCK), users", "a users"},
		{"DELETE users", "users"},
		{"UPDATE a, users SET c = 1", "a users"},
		{"WITH users AS (SELECT * FROM users) SELECT * FROM users", "users"},
		{"WITH users AS (SELECT 1) DELETE FROM users", "users"},
		{"SELECT 1; SELECT * FROM users", "users"},
		{"SELECT * FROM `a`, [b], \"c\"", "a b c"},
	} {
		if got := lite.CollectTables(tc.sql); !tc.matches(got) {
			t.Errorf("%q: tables %q, want %q", tc.sql, got, tc.tables)
		}
	}
}
