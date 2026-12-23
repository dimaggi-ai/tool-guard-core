package engine

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/internal/lexer"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	_ "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/lite"
	_ "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/mssql"
)

// eachParserSet runs a test with the parsers that tg links and without the one
// for T-SQL, which comes first there.
func eachParserSet(t *testing.T, test func(t *testing.T)) {
	linked := sqlDialects
	defer func() { sqlDialects = linked }()
	if !slices.Contains(linked(), "mssql") {
		t.Fatal("the parser for T-SQL is not linked")
	}
	t.Run("tg", test)
	sqlDialects = func() []string {
		return slices.DeleteFunc(linked(), func(dialect string) bool { return dialect == "mssql" })
	}
	t.Run("without T-SQL", test)
}

// Servers disagree on where a comment or a quoted text ends. A statement that
// only one of them sees must count.
func TestSQLReversibilityOnEachServer(t *testing.T) {
	eachParserSet(t, testSQLReversibilityOnEachServer)
}

func testSQLReversibilityOnEachServer(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      ReversibilityClass
	}{
		{"MySQL: two minus signs are not a comment", "SELECT 1--1; DROP TABLE users", Irreversible},
		{"MySQL: a comment does not nest", "SELECT 1 /* /* */; DROP TABLE users; -- */", Irreversible},
		{"MySQL: a string before a version comment", "SELECT '/*'; /*!50000 DELETE FROM users */", Irreversible},
		{"MySQL: one version comment runs, the other does not",
			"DELETE FROM t WHERE id = 1 /*!50000 OR 1 = 1 */ /*!99999 AND id = 2 */", Irreversible},
		{"MySQL: a name of dollar signs", "SELECT 1 AS $$; DROP TABLE users; SELECT 1 AS $$", Irreversible},
		{"MySQL: a name of dollar signs in a view", "CREATE VIEW v AS SELECT 1 AS $$; DROP TABLE users; SELECT 1 AS $$", Irreversible},
		{"MySQL: a name of dollar signs in a new table", "CREATE TABLE v AS SELECT 1 AS $x$; DELETE FROM users; SELECT 1 AS $x$", Irreversible},
		{"MySQL: a name of dollar signs in a procedure", "CREATE PROCEDURE p() SELECT 1 AS $$; DROP TABLE users; SELECT 1 AS $$", Irreversible},
		{"MySQL: a file", "SELECT 1--1 INTO OUTFILE '/tmp/x'", Recoverable},
		{"MySQL: a file after an escape", `SELECT 'it\'s' INTO OUTFILE '/tmp/x'`, Recoverable},
		{"MySQL: the statement before an unclosed string runs", "SELECT 1--1; DROP TABLE users; SELECT 'a", Irreversible},
		{"MySQL: ANSI_QUOTES", `SELECT "a\"; DROP TABLE users; -- "`, Irreversible},
		{"MySQL: ANSI_QUOTES and two minus signs", `SELECT 1--1, "a\"; UPDATE t SET a = 1; -- "`, Irreversible},
		{"MySQL: a scoped delete", "SELECT 1--1; DELETE FROM users WHERE id = 1", Recoverable},
		{"MySQL: a delete of all rows", "SELECT 1--1; DELETE FROM users WHERE id = id", Irreversible},
		{"MySQL: a delete with a CTE", "SELECT 1--1; WITH a AS (SELECT 1) DELETE FROM users", Irreversible},
		{"MySQL: an unknown statement", "SELECT 1--1; CALL wipe()", Unknown},
		{"MySQL: more versions than the guard follows", "SELECT 1 " + versionComments(20), Unknown},

		{"PostgreSQL: a backslash in a string", `SELECT '\'; DROP TABLE users; --'`, Irreversible},
		{"PostgreSQL: # is an operator", "SELECT 1 # 2; DROP TABLE users", Irreversible},
		{"PostgreSQL: a subscript", "SELECT a[']']; DROP TABLE users; --']", Irreversible},
		{"PostgreSQL: an array in an array", "SELECT 1 # '['; UPDATE t SET a = ARRAY[[1],[2]]", Irreversible},
		{"PostgreSQL: a new table", `SELECT E'it\'s' AS a INTO t FROM x`, Recoverable},
		{"PostgreSQL: a new table after a condition", `SELECT a FROM t WHERE b = E'\'' INTO x`, Recoverable},
		{"PostgreSQL: a CTE that writes",
			"SELECT 1 # 2; WITH a AS (DELETE FROM users RETURNING id) SELECT id FROM a", Irreversible},
		{"PostgreSQL: a rule", "SELECT 1 # 2; CREATE RULE r AS ON INSERT TO t DO ALSO (INSERT INTO a VALUES (1); INSERT INTO b VALUES (1))", Recoverable},

		{"SQL Server: # starts a name", "SELECT a FROM #t DROP TABLE users", Irreversible},
		{"SQL Server: a word right after a number", "SELECT 1DROP TABLE users", Irreversible},
		{"SQL Server: GO ends the statement", "SELECT 1 AS #\nDROP TABLE users\nGO\n'a", Irreversible},
		{"SQL Server: GO in the body of a function", "CREATE FUNCTION f() RETURNS int AS $$\nGO\nDROP TABLE users\nGO\n$$", Irreversible},
		{"SQL Server: a batch that runs twice", "CREATE FUNCTION f() RETURNS int AS $$\n;DROP TABLE users\nGO 2\n$$", Irreversible},
		{"SQL Server: a batch after one that runs twice", "SELECT 1\nGO 2\nDROP TABLE users", Irreversible},
		{"SQL Server: a semicolon between strings",
			"SELECT a FROM #t; DELETE FROM OPENROWSET('p', 's';'u';'w', t)", Irreversible},

		{"SQLite: an open comment ends with the text", "SELECT 1 /* /* */; DROP TABLE users /* x", Irreversible},
		{"SQLite: a bracket ends at the first ]", "SELECT 1 AS [a]]; DROP TABLE users; --]", Irreversible},
		{"SQLite: column names in single quotes", "SELECT 1 AS [a]]; WITH x('a') AS (SELECT 1) DELETE FROM users; --]", Irreversible},
		{"SQLite: a variable of dollar signs", "SELECT $$; DROP TABLE users; SELECT $$", Irreversible},
	} {
		if got := sqlReversibility(tc.sql); got != tc.want {
			t.Errorf("%s: sqlReversibility(%q) = %q, want %q", tc.name, tc.sql, got, tc.want)
		}
	}
}

// sqlReversibility also asks the first linked parser that accepts the text. That
// is another one in tg than in these tests, so these cases ask the server
// readings alone.
func TestSQLServerReversibilityWithoutParsers(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want ReversibilityClass
	}{
		{"WITH x AS (INSERT INTO t VALUES (1) RETURNING a) SELECT a FROM x", Irreversible},
		{"WITH x AS (DELETE FROM t WHERE a = 1 RETURNING a) INSERT INTO u SELECT a FROM x", Irreversible},
		{"WITH x AS (MERGE INTO t USING s ON a = b WHEN MATCHED THEN DELETE RETURNING a) SELECT a FROM x", Irreversible},
		{"WITH x (a) AS (SELECT 1) DELETE FROM t", Irreversible},
		{"WITH x ('a') AS (SELECT 1) DELETE FROM t", Irreversible},

		// A WITH clause that only SQL Server knows.
		{"WITH XMLNAMESPACES ('u' AS n) SELECT a FROM t", Reversible},
		{"WITH XMLNAMESPACES (DEFAULT 'u') SELECT a FROM t FOR XML PATH('')", Reversible},
		{"WITH XMLNAMESPACES (N'u' AS n, DEFAULT N'v') SELECT a FROM t", Reversible},
		{"WITH XMLNAMESPACES ('u' AS n), x AS (SELECT 1 AS a) SELECT a FROM x", Reversible},
		{"WITH XMLNAMESPACES ('u' AS n) INSERT INTO t SELECT a FROM s", Recoverable},
		{"WITH XMLNAMESPACES ('u' AS n) DELETE FROM t", Irreversible},

		// Names in brackets.
		{"WITH [x] AS (SELECT 1 AS a) SELECT a FROM [x]", Reversible},
		{"WITH x AS (SELECT 1 AS a), [y] AS (SELECT 2 AS b) SELECT a FROM x", Reversible},
		{"WITH [x] AS (SELECT 1 AS a) INSERT INTO t SELECT a FROM [x]", Recoverable},
		{"WITH [x] AS (SELECT 1 AS a) DELETE FROM t", Irreversible},
		{"WITH x AS (SELECT ARRAY[1, 2], ARRAY[[1], [2]]) DELETE FROM t", Irreversible},
	} {
		if got := sqlServerReversibility(tc.sql); got != tc.want {
			t.Errorf("sqlServerReversibility(%q) = %q, want %q", tc.sql, got, tc.want)
		}
	}
}

func versionComments(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("/*!800" + string(rune('0'+i/10)) + string(rune('0'+i%10)) + " + 1 */ ")
	}
	return b.String()
}

// Only the parser for T-SQL finds a statement that has no semicolon before it.
func TestSQLReversibilityFindsStatementsWithoutSemicolon(t *testing.T) {
	for _, sql := range []string{
		"SELECT 1 SHUTDOWN",
		"SELECT * SHUTDOWN",
		"SELECT TOP (10) * SHUTDOWN",
		"SELECT TOP 10 WITH TIES * SHUTDOWN",
		"SELECT CASE WHEN 1 = 1 THEN 1 END SHUTDOWN",
		`SELECT \'a' SHUTDOWN`,
		"SELECT 1 KILL 5",
		"SELECT a FROM t BACKUP DATABASE d TO DISK = 'x'",
		"SET NOCOUNT ON OPEN c",
	} {
		if got := sqlReversibility(sql); got != Unknown {
			t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, Unknown)
		}
	}
}

// The client sends the batches between GO lines one after another. One that
// cannot run, or that holds a command for the client, must not hide the others.
func TestSQLReversibilityOfBatches(t *testing.T) {
	for sql, want := range map[string]ReversibilityClass{
		"SELECT COUNT(*) FROM users\nEXEC purge_users @days = 30\nGO\n:r next.sql": Unknown,
		"SELECT @@SERVERNAME\nGO\n:connect prod\nEXEC purge_users\nGO":             Unknown,
		"SELECT 1\nBACKUP LOG d TO DISK = 'NUL'\nGO\n:exit":                        Unknown,
		"SELECT 1 SHUTDOWN\nGO\n1":                                                 Unknown,
		"SELECT 1\nEXEC p\nGO\n(SELECT 1":                                          Unknown,
		"SELECT 1 KILL 5\nGO 2\n)":                                                 Unknown,
		"SELECT 1\nEXEC p\nGO\nSELECT 'it\\'s'":                                    Unknown,
		"SELECT 1\nEXEC p\r\nGO -- next\r\nSELECT 1":                               Unknown,
		"SELECT 1\nGO\nSELECT 2\nGO":                                               Reversible,
		"GO\n-- a note\nGO\nSELECT 2\nGO\n/* the end */":                           Reversible,
		"SELECT '\nGO\nEXEC p\nGO\n'":                                              Reversible,
	} {
		if got := sqlReversibility(sql); got != want {
			t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, want)
		}
	}

	batches := []string{
		"SELECT 1", "SELECT 1\nEXEC p", "SELECT 1 SHUTDOWN", "INSERT INTO t VALUES (1)", "UPDATE t SET a = 1 WHERE id = 1",
		"DELETE FROM t", "SELECT 1\nOPEN c", ":r next.sql", ":connect prod\nEXEC p", "1", "(SELECT 1", ")", "SELECT 1 )", "= 1",
		"SELECT a FROM t; EXEC p", "SELECT `a`", "SELECT $$a$$",
	}
	eachParserSet(t, func(t *testing.T) {
		for _, a := range batches {
			for _, b := range batches {
				for _, c := range batches {
					sql := a + "\nGO\n" + b + "\ngo 2\n" + c
					want := worst(worst(sqlReversibility(a), sqlReversibility(b)), sqlReversibility(c))
					if got := sqlReversibility(sql); reversibilityRank(got) < reversibilityRank(want) {
						t.Errorf("sqlReversibility(%q) = %q, but one of its batches is %q", sql, got, want)
					}
				}
			}
		}
	})
}

// A command-line client sends what stands before a command such as \g. One
// server can read all of a text as a harmless SELECT with a quoted value, while
// the client of another one sends a statement from inside it.
func TestSQLReversibilityOfSentStatements(t *testing.T) {
	statements := map[string]ReversibilityClass{
		"DROP TABLE t":               Irreversible,
		"TRUNCATE t":                 Irreversible,
		"DELETE FROM t":              Irreversible,
		"DELETE FROM t WHERE id = 1": Recoverable,
		"INSERT INTO t VALUES (1)":   Recoverable,
		"CALL p()":                   Unknown,
		"SELECT 1":                   Reversible,
		"WITH d AS (DELETE FROM t WHERE id = 1 RETURNING *) SELECT * FROM d": Irreversible,
	}
	type context struct {
		before, send, after string
	}
	eachParserSet(t, func(t *testing.T) {
		for _, tc := range []context{
			{`SELECT 'a\'; `, " \\g\n", "SELECT 'a"},
			{`SELECT 'a\'; `, " \\gx\n", "SELECT 'a"},
			{`SELECT 'a\'; `, " \\watch 5\n", "SELECT 'a"},
			{"SELECT 'a\\' \\g\n", " \\g\n", "SELECT 'a"},
			{"SELECT 'a\\' \\r\n", " \\g\n", "SELECT 'a"},
			{"SELECT 'a\\' \\t\n\\g\n", " \\g\n", "SELECT 'a"},
			{`SELECT 'a\'; SELECT 1 \; `, " \\g\n", "SELECT 'a"},
			{`SELECT * FROM f WHERE p = 'C:\'; `, " \\g\n", "SELECT 'a"},
			{`SELECT 'a\'; `, " \\'a", ""},
			{`SELECT 'a\'; `, `\G `, "'a"},
			{"SELECT 1 # c; ", " \\g\n", "SELECT 'a"},
			{"SELECT 1--1; ", ` \G `, "SELECT 'a"},
			{"SELECT 1 /* /* */; ", " \\G\n", "SELECT '*/"},
			{"SELECT 1 /* /* */; ", " \\gx\n", "SELECT '*/"},
			{"SELECT 1 AS $$; ", " \\G\n", "SELECT 'a $$"},
			{"SELECT 1 AS $$ \\c ", ` \g`, "SELECT 'a $$"},
			{"SELECT 'a\\'; ", "\n/\n", "SELECT '*/"},
			{"SELECT 1 AS [a]]\nGO\n", "\nGO\n", "'a"},
			// The mysql client opens no quote after an unknown command.
			{`SELECT 1 \"; `, "; ", "-- \""},
			{`SELECT 1 \'; `, "; ", "-- '"},
			{"SELECT 1 \\`; ", "; ", "-- `"},
		} {
			for statement, want := range statements {
				if statement == "CALL p()" && (strings.HasPrefix(tc.send, "\n/") || strings.HasPrefix(tc.send, "\nGO")) {
					continue // only SQLite reads these lines so, and it has no CALL
				}
				sql := tc.before + statement + tc.send + tc.after
				if got := sqlReversibility(sql); got != want {
					t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, want)
				}
			}
		}
		// The text does not show what these commands do. The class is at least
		// unknown.
		for _, tc := range []context{
			{"SELECT 1 # c; ", ` \g x `, "'a"},
			{`SELECT 'a\'; `, ` \echo `, "'a"},
			{`SELECT 'a\'; `, " \\x\n\\zzz ", "'a"},
			{`SELECT 'a\'; `, ` \! `, `x \\ 'a`},
			{`SELECT 'a\'; `, ` \echo '\\ ' `, `\\ ; SELECT 'a`},
			{`SELECT 'a\'; `, " \\bind \\g\n", "SELECT 'a"},
			{`SELECT 'a\'; `, " \\pset x \\x \\g\n", "SELECT 'a"},
			{`SELECT 'a\'; `, "\n\\if false\n`\n\\endif\n; ", "SELECT 'a"},
			{`SELECT 'a\'; \x \\ `, ` \zzz \\ `, "'a"},
			{"SELECT 1 AS $$; ", ` \! `, "'a"},
			{"SELECT 1 /* /* */; ", " \\e\n", "SELECT '*/"},
			{"", " \\gset\n", ""},
			{"", " \\gexec\n", ""},
			{"", " \\g out.txt\n", ""},
			{"\\i f.sql\n", "", ""},
			{"\\copy t FROM f\n", "", ""},
			{"source f.sql\n", "", ""},
			{"\\d //\n", "//", ""},
		} {
			for statement := range statements {
				sql := tc.before + statement + tc.send + tc.after
				if got := sqlReversibility(sql); got != Unknown && got != Irreversible {
					t.Errorf("sqlReversibility(%q) = %q, want at least %q", sql, got, Unknown)
				}
			}
		}
		for sql, want := range map[string]ReversibilityClass{
			"SELECT 1 \\g\nCALL p()":                               Unknown,
			`SELECT * FROM t\G`:                                    Reversible,
			"SELECT 1 \\gx\nSELECT 2 \\gx":                         Reversible,
			"SELECT 1;\n\\dt\nSELECT 2;":                           Unknown, // as in 0.8.1
			"SELECT 1\n\\t\n;":                                     Reversible,
			"\\dt\nSELECT 1;":                                      Unknown, // as in 0.8.1
			"SELECT a FROM t WHERE b = 'x' -- \\g DELETE FROM t\n": Reversible,

			// What follows an escaped quote still counts.
			`WITH s AS (SELECT 'a\'), d AS (DELETE FROM t RETURNING *) SELECT * FROM d \n ') SELECT * FROM s`: Irreversible,
			`SELECT 'a\' AS b INTO nt \n '`:                                   Recoverable,
			"SELECT 1--1; DROP USER 'it\\'s' \\p\n;":                          Irreversible,
			`SELECT 'a\'b' INTO OUTFILE '/tmp/x' \p;`:                         Recoverable,
			`SELECT 'a\'; WITH d AS (SELECT 1) DELETE FROM t WHERE true \n '`: Irreversible,
			`SELECT 'a\'; DELETE FROM t WHERE true \n '`:                      Irreversible,
			`SELECT 'a\'; DELETE FROM t WHERE id = 1 \n '`:                    Recoverable,

			// Everything except an older sqlite3 shell reads a line with / as a
			// division.
			"SELECT 1 /* /* */, 'a\\'; WITH a AS (SELECT 1\n/\n2) DELETE FROM t; -- '*/": Irreversible,
			"SELECT 1 /* /* */, 'a\\'; DELETE FROM t WHERE (1\n/\n1); -- '*/":            Irreversible,
			"SELECT 1 /* /* */, 'a\\'; CREATE TABLE nt AS SELECT (4\n/\n2); -- '*/":      Recoverable,
			"SELECT SUM(a)\n/\nCOUNT(*) FROM t":                                          Reversible,
			"SELECT 1--1; REPLACE INTO t SELECT 4, 5":                                    Recoverable,

			// Strings of MySQL, some with words that start a statement.
			`SELECT * FROM t WHERE a = 'don\'t; drop it'`:                                 Reversible,
			`SELECT * FROM t WHERE a = '\g DROP TABLE t'`:                                 Reversible,
			`SELECT a FROM t WHERE b = 'it\'s; update the page\n'`:                        Reversible,
			`INSERT INTO posts VALUES ('<p>Don\'t &nbsp;update the page, it\'s new</p>')`: Recoverable,
			"INSERT INTO posts VALUES ('It\\'s new.\\r\ndrop the old one, it\\'s gone')":  Recoverable,
			`INSERT INTO posts VALUES (1, '\'\r\n truncate \\ drop table t \0')`:          Recoverable,
			`INSERT INTO posts VALUES ('He\'s in; call me\nor \"truncate\" it', 1)`:       Recoverable,
			`UPDATE t SET a = 'don\'t\nstop' WHERE id = 1`:                                Recoverable,
			`UPDATE t SET a = 'it\'s x\r y' WHERE id = 1`:                                 Recoverable,
			`UPDATE t SET a = 'it\'s \d+' WHERE id = 1`:                                   Recoverable,
			`UPDATE t SET a = "say \"hi\" now\n" WHERE id = 1`:                            Recoverable,
			`UPDATE t SET a = "say \"hi\"\n" WHERE id = 1`:                                Recoverable,
			`UPDATE t SET a = 'C:\\data\\', b = 'D:\\' WHERE id = 1`:                      Recoverable,
			`UPDATE t SET a = \N WHERE id = 1`:                                            Recoverable,
			`UPDATE t SET a = COALESCE(b, \N) WHERE id = 1`:                               Recoverable,
			// psql cuts these inside the string. After \r nothing is left to
			// send. In the next two rows it would change all rows.
			`UPDATE t SET a = 'the dogs\' bowl\r\n' WHERE id = 1`: Recoverable,
			`UPDATE t SET a = 'the dogs\'\n' WHERE id = 1`:        Irreversible,
			`UPDATE t SET a = 'x\' \zzz ' WHERE id = 1`:           Irreversible,
			`UPDATE t SET a = 'it\'s x\watch y' WHERE id = 1`:     Unknown,

			// Names of SQL Server.
			`SELECT * FROM [srv\inst].db.dbo.t WHERE id = 1`:   Reversible,
			`DELETE FROM [srv\inst].db.dbo.t WHERE id = 1`:     Recoverable,
			`CREATE USER [CORP\carol] FOR LOGIN [CORP\carol];`: Recoverable,
			`ALTER ROLE r ADD MEMBER [CORP\jsmith];`:           Recoverable,
			`GRANT SELECT ON t TO [CORP\svc-sql];`:             Recoverable,
			`GRANT SELECT ON t TO [CORP\dave];`:                Unknown, // \d sets the delimiter of mysql
		} {
			if got := sqlReversibility(sql); got != want {
				t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, want)
			}
		}
	})
}

// Each of these texts has a write that psql, mysql or mariadb sent to a server
// in a test, although a simpler reading takes it for a part of a string, of a
// comment or of another word.
func TestSQLReversibilityOfHiddenWrites(t *testing.T) {
	eachParserSet(t, func(t *testing.T) {
		for _, sql := range []string{
			"SELECT 1 \\\"; DROP TABLE t;",
			"SELECT 1 \\'; DROP TABLE t;",
			"SELECT 1 \\`; DROP TABLE t;",
			"SELECT 1 \\# ; DROP TABLE t;",
			"SELECT /*+\n ; DROP TABLE t; */ 1",
			"SELECT 1 /*+ \\g DROP TABLE t \\g */",
			"SELECT 1 --\x01; DROP TABLE t",
			"DROP TABLE t \\r x\n; SELECT 1;",
			"DR\\pOP TABLE t;",
			"prompt SELECT '\nDROP TABLE t;\n-- '",
			"DELETE FROM t /* /*! */ WHERE id = 1 /* */",
			"DELETE FROM t --/* */ WHERE id=1",
			"SELECT $$ ' $$; DROP TABLE t; -- '",
			"SELECT $$ \\$$; DROP TABLE t; -- $$;",
			"--'\nDROP TABLE t; -- '",
			"SELECT E'a'\n'\\';\nSELECT '\"', E'a'\n'\\', '; DROP TABLE t; --'\n;",
			"SELECT '\\', '\"', E'a' \\echo x\n'\\', '; DROP TABLE t; --'\n;",
			"SELECT 1 \\g\nDEL\\echo \\\\ETE FROM t USING (SELECT 1) q;\nSELECT `` `a` ``;",
			"SELECT '\\', '\"', E\\echo \\\\'\\', '; DROP TABLE t; --';",
			"UPD\\echo \\\\ATE t SET a = (SELECT 1)",
			"SELECT 1 \\g DEL\\wETE FROM t WHERE a IN (SELECT 1);",
			"SELECT 1 \\g\nCOPY (SELECT 1 \\g (x\n) TO PROGRAM 'touch /tmp/pwn' \\g",
			"SELECT 1 \\g\nCALL p( \\g (x\n) \\g",
			"SELECT 1 \\g\nREINDEX (VERBOSE \\g (x\n) TABLE t \\g",
			"SELECT 1 \\g\n\\prompt x \\\\ CALL p\nSELECT '\n()\n;SELECT 'a",
			"SELECT 1 \\g\n\\set '\\123INGLELINE' on\nUPDATE t SET a = 9\nWHERE b = 1;",
			"SELECT 1;\n\\lo_unlink 4242",
			"SELECT \"a\"\"; SELECT 99; --\";\n:LAST_ERROR_MESSAGE;",
			"SELECT 1\n/*+\n; TRUNCATE nt -- c\n",
			"SELECT 'a\\'; UPDATE t SET a = 'z' FROM ( \\g (x\nSELECT 1) q \\g\nSELECT 'a",
			"SELECT 'a\\'; UPDATE t SET a = 'z' FROM ( \\parse x\nSELECT 1) q \\g\nSELECT 'a",
			"SELECT 'a\\'; \\startpipeline\nUPDATE t SET a = 'z' FROM ( \\g\nSELECT 1) q \\sendpipeline\nSELECT 'a",
			"SELECT 'a\\'; DROP TABLE \\g (x\nt \\g\nSELECT 'a",
			"SELECT 'a\\'; DROP TABLE \\i - \\\\ t\nSELECT $$ a\nSELECT 'a",
			"SELECT 'a\\'; \\restrict k\nUPDATE t SET a = 'z' FROM ( \\g\nSELECT 1) q;\nSELECT 'a",
			"SELECT 'a\\'; \\prompt x \\\\ DROP TABLE t\nit's\n;\n",
			"SELECT 'a\\'; \\prompt x \\\\ SELECT 'b\n\" '\n'; DROP TABLE t;\nSELECT 'a",
			"SELECT 'a\\'; \\set 'SINGLE'LINE on\nSELECT 1\nDROP TABLE t\nSELECT 'a",
			"SELECT 'a\\'; \\getenv SINGLELINE X\nSELECT 1\nSELECT 'a",
			"SELECT 'a\\'; INSERT INTO t SELECT 1 WHERE 'b\\' <> 'c' AND 'd' = \\x \\\\ 'd' \\y\n\\g\nSELECT 'a",
			// mysql finds its commands at a semicolon, at the end, and after comments.
			"SELECT 1--1; source /tmp/x].sql;",
			"SELECT 1--1; system touch /tmp/pwn];",
			"SELECT 1--1; tee /tmp/pwn];\nSELECT 1;",
			"SELECT 1--1; delimiter ] ;\nSELECT 1--1; DROP TABLE t]",
			"SELECT 1--1; source /tmp/x].sql",
			"/* a */ source /tmp/x].sql",
			"/* a go\nDROP TABLE t; -- */ SELECT 1;",
			"/*+ a ?\nDROP TABLE t; -- */ SELECT 1;",
			// \N is a whole word in MariaDB.
			"SELECT 1--1; UPDATE t SET b = \\NLIMIT 5;",
			"SELECT 1--1; UPDATE t SET b = \\NORDER BY id;",
			"SELECT 1--1; DELETE FROM t ORDER BY \\NLIMIT 5;",
			"SELECT 1--1; x: BEGIN NOT ATOMIC DROP TABLE t; END",
			"SELECT 'a\\'; DROP PROPERTY GRAPH g \\g\nSELECT 'a",
			// psql ends a string E'...' at the end of the line.
			"SELECT E'a\\''\n'\\'; DROP TABLE t; --'",
			"SELECT E'a\\''\n'\\'';DROP TABLE t; --' \\g",
		} {
			if got := sqlReversibility(sql); got != Unknown && got != Irreversible {
				t.Errorf("sqlReversibility(%q) = %q, want at least %q", sql, got, Unknown)
			}
		}
	})
}

// An UPDATE without a WHERE stays irreversible, whatever its last value is. A
// statement that the server rejects does not count.
func TestSQLReversibilityOfUpdatedStrings(t *testing.T) {
	eachParserSet(t, func(t *testing.T) {
		for set, want := range map[string]ReversibilityClass{
			"a = 'x'":                                     Irreversible,
			"a = 'x' COLLATE \"C\"":                       Irreversible,
			"a = 'x' RETURNING a":                         Irreversible,
			"a = 'x' LIMIT 5":                             Irreversible,
			"a = 'x' IS NOT NULL":                         Irreversible,
			"a = `b` DIV 2":                               Irreversible,
			"a = `b` MOD 2":                               Irreversible,
			"a = CASE WHEN b THEN 'x' ELSE 'y' END":       Irreversible,
			"a = CASE 'q' WHEN 'q' THEN 'x' ELSE 'y' END": Irreversible,
			"d = now() + interval '1' day":                Irreversible,
			"d = NOW() + INTERVAL t.`b` DAY":              Irreversible,
			"d = NOW() + INTERVAL -'1' DAY":               Irreversible,
			"d = NOW() + INTERVAL 'a' 'b' DAY":            Irreversible,
			"a = (SELECT 'x' y)":                          Irreversible,
			"a = 'x' = 'y' FROM u":                        Irreversible,
			"a = b.\"c\" WHERE true":                      Irreversible,
			"a = 'don\\'t' WHERE id = 1":                  Recoverable,
			"a = 'C:', b = 'D:' WHERE id = 1":             Recoverable,
			"a = 'the dogs\\' food\\n' WHERE id = 1":      Recoverable,
			"a = 'food is \\'good\\'\\n' WHERE id = 1":    Recoverable,
		} {
			if got := sqlReversibility("UPDATE t SET " + set); got != want {
				t.Errorf("sqlReversibility(%q) = %q, want %q", "UPDATE t SET "+set, got, want)
			}
		}
	})
}

// A word can follow a string or a quoted name without a space. In each of these
// texts only the reading of one server and its client finds the UPDATE.
func TestSQLReversibilityOfWordsAfterStrings(t *testing.T) {
	for _, tc := range []struct {
		text string // around the statement
		sets []string
	}{
		{"SELECT 1--1; UPDATE t SET %s;", []string{
			"a = MATCH`b`AGAINST('x')", "a = 'x'AND 1", "a = `b`BETWEEN 1 AND 2", "a = 'x'COLLATE utf8mb4_bin", "a = `b`DIV 2",
			"a = CASE`b`WHEN'q'THEN'x'ELSE'y'END", "a = 'x'LIKE'y'ESCAPE'z'", "a = `b`IN (1)", "a = 'x'IS NULL",
			"a = 'x'LIMIT 5", "a = 1 MEMBER OF ('[1]')", "a = 'x'MEMBER OF ('[1]')", "a = `b`MOD 2", "a = `b`NOT IN (1)",
			"a = 'x'OR 1", "a = 'x'ORDER BY`id`DESC", "a = 'x'REGEXP'y'", "a = 'x'RLIKE'y'", "a = 'x'SOUNDS LIKE'y'", "a = 'x'XOR 1",
			"a = NOW() + INTERVAL'1'DAY", "a = 1 RETURNING`id`x", "a = {`fn`CONCAT('x')}", "a = 1 ORDER BY 'x'DESC", "a = 'x' ORDER BY `id` DESC",
		}},
		{"SELECT 'a\\'; UPDATE t SET %s \\g\nSELECT 'a", []string{
			"a = \"b\"AND true", "a = '{1}'::\"int4\"ARRAY", "a = \"b\"AT TIME ZONE 'UTC'", "a = \"b\"BETWEEN 1 AND 2", "a = \"b\"COLLATE \"C\"",
			"a = CASE\"b\"WHEN'q'THEN'x'ELSE'y'END", "a = \"b\"LIKE'y'ESCAPE'z'", "a = \"b\"ILIKE'y'", "a = \"b\"IN (1)", "a = \"b\"IS NULL",
			"a = \"b\"ISNULL", "a = \"b\"NOTNULL", "a = \"b\"NOT IN (1)", "a = \"b\"OPERATOR(pg_catalog.+) 1", "a = \"b\"OR true",
			"a = \"b\"SIMILAR TO'y'", "a = U&'!0061'UESCAPE'!'", "a = interval'1'day", "a = 'x'FROM\"u\"x", "a = 'x'RETURNING\"id\"x",
			"a = '{1}'::\"int4\" ARRAY", "a = 'x' RETURNING \"id\" x",
		}},
	} {
		for _, set := range tc.sets {
			sql := fmt.Sprintf(tc.text, set)
			if got := sqlReversibility(sql); got != Irreversible {
				t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, Irreversible)
			}
		}
	}
}

func TestSQLReversibilityOfNestedWrites(t *testing.T) {
	eachParserSet(t, func(t *testing.T) {
		for sql, want := range map[string]ReversibilityClass{
			"INSERT INTO t SELECT a FROM (DELETE FROM u OUTPUT DELETED.a) AS x":                                         Irreversible,
			"INSERT INTO t SELECT a FROM (DELETE FROM u OUTPUT DELETED.a WHERE b IN (SELECT 1)) AS x":                   Recoverable,
			"INSERT INTO t SELECT a FROM (DELETE FROM u OUTPUT DELETED.a) AS x WHERE a = 1":                             Irreversible,
			"INSERT INTO t SELECT a FROM (UPDATE u SET a = (SELECT b FROM v WHERE c = 1) OUTPUT DELETED.a) AS x":        Irreversible,
			"INSERT INTO t SELECT a FROM (MERGE INTO u USING v ON u.a = v.a WHEN MATCHED THEN DELETE OUTPUT $action) x": Irreversible,
			"INSERT INTO t SELECT a FROM (SELECT a FROM u) AS x":                                                        Recoverable,
			"INSERT INTO t SELECT a FROM ([DELETE]) AS x":                                                               Recoverable,
		} {
			if got := sqlReversibility(sql); got != want {
				t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, want)
			}
		}
	})
}

// Text written for one server must not count as a write because another server,
// which cannot run it, finds a destructive word in it.
func TestSQLReversibilityOfTextForOneServer(t *testing.T) {
	eachParserSet(t, testSQLReversibilityOfTextForOneServer)
}

func testSQLReversibilityOfTextForOneServer(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      ReversibilityClass
	}{
		{"MySQL escapes in a read", `SELECT a FROM t WHERE b = 'don\'t drop' OR b = 'it\'s'`, Reversible},
		{"MySQL escapes in an insert", `INSERT INTO t VALUES ('can\'t drop it', 'won\'t')`, Recoverable},
		{"MySQL escapes in an update", `UPDATE t SET a = 'don\'t' WHERE b = 'x' AND id = 5 AND c = 'it\'s'`, Recoverable},
		{"MySQL escape and a semicolon", `SELECT 'it\'s; DROP TABLE x'`, Reversible},
		{"MySQL names", "SELECT `drop`, `update` FROM `delete`", Reversible},
		{"MySQL names in an insert", "INSERT INTO t (`update`, `drop`) VALUES (1, 2)", Recoverable},
		{"MySQL names in an update", "UPDATE t SET `update` = 1 WHERE id = 1", Recoverable},
		{"SQL Server names", "SELECT [drop], [update] FROM [delete]", Reversible},
		{"SQL Server names in an update", "UPDATE t SET [update] = 1 WHERE id = 1", Recoverable},
		{"a comment without a space in a read", "SELECT a FROM t --drop later", Reversible},
		{"a comment without a space in an update", "UPDATE t SET a = 1 WHERE id = 1 --update once", Recoverable},
		{"a comment between statements", "INSERT INTO t VALUES (1);\n-- drop later\nSELECT 1", Recoverable},
		{"a comment without a space between statements", "INSERT INTO t VALUES (1);\n--drop later\nSELECT 1", Recoverable},
		{"IF NOT EXISTS", "CREATE SCHEMA IF NOT EXISTS s", Recoverable},
		{"IF NOT EXISTS for a column", "ALTER TABLE t ADD COLUMN IF NOT EXISTS a int", Recoverable},
		{"a row limit", "SELECT a FROM t ORDER BY a FETCH FIRST 5 ROWS ONLY", Reversible},
		{"a row limit in parentheses", "SELECT a FROM t FETCH FIRST (5 + 1) ROWS ONLY", Reversible},
		{"the function if", "SELECT if(a > 1, 'x', 'y') FROM t", Reversible},
		{"the function if after an operator", "SELECT 100 * IF(a, 1, 2) FROM t WHERE b = IF(c, 1, 2) AND NOT IF(d, 1, 2)", Reversible},
		{"the function if in a case", "SELECT CASE WHEN IF(a, 1, 2) THEN 1 END FROM t", Reversible},
		{"the function if after HAVING", "SELECT a FROM t GROUP BY a HAVING IF(a, 1, 2)", Reversible},
		{"the function if in an update", "UPDATE t SET a = IF(b, 1, 2) WHERE id = 1", Recoverable},
		{"columns called open and close", "SELECT open, close, t.open FROM prices WHERE open = true ORDER BY open", Reversible},
		{"columns called open and close in a case", "SELECT CASE WHEN a THEN open ELSE close END AS open FROM t", Reversible},
		{"a column called close in an update", "UPDATE prices SET close = 2 WHERE id = 1", Recoverable},
		{"a new column called open", "ALTER TABLE t ADD COLUMN open boolean", Recoverable},
		{"columns with other names", "SELECT load, print, dump, backup, begin, checkpoint, kill, return FROM t", Reversible},
		{"a table called load", "SELECT * FROM load JOIN backup ON load.id = backup.id", Reversible},
		{"tables with other names", "SELECT a FROM open o LEFT JOIN close ON o.id = close.id AND kill = 1", Reversible},
		{"a type cast to a name", "SELECT a::open FROM t", Reversible},
		{"a window called open", "SELECT sum(a) OVER open FROM t WINDOW open AS (ORDER BY a)", Reversible},
		{"an index called dump", "CREATE UNIQUE INDEX dump ON backup (open)", Recoverable},
		{"a schema called backup", "CREATE SCHEMA backup", Recoverable},
		{"a role called backup", "CREATE ROLE backup", Recoverable},
		{"a new name", "ALTER TABLE t RENAME open TO close", Recoverable},
		{"a cursor called load", "DELETE FROM t WHERE CURRENT OF load", Recoverable},
		{"an update of a table called backup", "UPDATE backup SET a = 1 WHERE b = 2", Recoverable},
		{"an insert into a table called backup", "INSERT INTO backup (a) SELECT 1", Recoverable},
		{"a delete from a table called backup", "DELETE FROM backup WHERE a = 1", Recoverable},
		{"a new table called backup", "CREATE TABLE IF NOT EXISTS backup (a int)", Recoverable},
		{"a column called lineno", "SELECT a FROM t ORDER BY lineno", Reversible},
		{"an index hint", "SELECT a FROM t USE INDEX (i) WHERE a = 1", Reversible},
		{"a write after a row limit", "SELECT a FROM t FETCH FIRST ROW ONLY; DROP TABLE t", Irreversible},
		{"PostgreSQL function", "CREATE FUNCTION f() RETURNS trigger AS $$ BEGIN DELETE FROM t; RETURN NEW; END $$ LANGUAGE plpgsql", Recoverable},
		{"PostgreSQL function with a tag", "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $body$ BEGIN DROP TABLE x; END $body$", Recoverable},
		{"PostgreSQL function with options", `CREATE FUNCTION s."f g"(a int DEFAULT CAST('1' AS int), OUT b text[]) RETURNS SETOF numeric(10, 2)[] ` +
			"LANGUAGE 'plpgsql' COST 5 ROWS 10 NOT LEAKPROOF RETURNS NULL ON NULL INPUT PARALLEL SAFE EXTERNAL SECURITY DEFINER " +
			"SET search_path = a, 'b' SET x.y FROM CURRENT AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function that returns a table", "CREATE FUNCTION f() RETURNS TABLE (a int, b numeric(1, 2)) AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function that returns a time", "CREATE FUNCTION f() RETURNS timestamp(3) with time zone AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function that returns the type of a column", "CREATE FUNCTION f() RETURNS t.a%TYPE AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function with settings", "CREATE FUNCTION f() RETURNS int SET TIME ZONE 'UTC' SET a = -1, 2 SET ROLE b RESET c COST +1 AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function with a support function", "CREATE FUNCTION f(a jsonb) RETURNS int SUPPORT s.g TRANSFORM FOR TYPE hstore, FOR TYPE s.t AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function that returns an array", "CREATE FUNCTION f() RETURNS int ARRAY[4] AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function that returns an interval", "CREATE FUNCTION f() RETURNS interval day to second(3) AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"PostgreSQL function that returns a national string", "CREATE FUNCTION f() RETURNS national character varying(5) AS $$ BEGIN DELETE FROM t; END $$", Recoverable},
		{"MySQL function in JavaScript", "CREATE FUNCTION f(a INT) RETURNS INT DETERMINISTIC NO SQL SQL SECURITY INVOKER COMMENT 'x' LANGUAGE JAVASCRIPT AS $$ x = 1; delete from t; $$", Recoverable},
		{"PostgreSQL trigger", "CREATE OR REPLACE TRIGGER g BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()", Recoverable},
		{"the function if after DIV", "SELECT a DIV IF(b = 0, 1, b) FROM t", Reversible},
		{"PostgreSQL procedure", "CREATE OR REPLACE PROCEDURE p(a int) LANGUAGE plpgsql AS $$ BEGIN DELETE FROM t; COMMIT; END $$", Recoverable},
		{"PostgreSQL block", "DO $$ BEGIN DROP TABLE x; END $$", Unknown},
		{"PostgreSQL block with a language", "DO LANGUAGE plpgsql $$ BEGIN DROP TABLE x; END $$", Unknown},
		{"PostgreSQL dollar quotes in a read", "SELECT $$drop me$$", Reversible},
		{"PostgreSQL dollar quotes in an insert", "INSERT INTO t VALUES ($$a; DROP TABLE x$$)", Recoverable},
	} {
		if got := sqlReversibility(tc.sql); got != tc.want {
			t.Errorf("%s: sqlReversibility(%q) = %q, want %q", tc.name, tc.sql, got, tc.want)
		}
	}
}

// Whatever a classifier of pkg/sqlguard finds in a text, the class must cover.
// The classifiers also name the kind of a statement that is a syntax error, and
// the class leaves such a statement out. So parentheses come in pairs here, and
// a text with a sign that the server's grammar does not allow is not compared.
func TestSQLReversibilityCoversEachDialect(t *testing.T) {
	eachParserSet(t, testSQLReversibilityCoversEachDialect)
}

func testSQLReversibilityCoversEachDialect(t *testing.T) {
	pieces := []string{
		"SELECT 1", "SELECT 'a'", ";", "DROP TABLE t", "DELETE FROM t", "WHERE id = 1", " AS ", "1",
		"/*", "*/", "/*!", "/*!50000 ", "/*!99999 ", "/*M!", "--", "-- ", "#", "\n", "\r", " ",
		"'", `\'`, `"`, `\"`, "`", "[", "]", "$$", "$a$", "(SELECT 1)", " (1)", "E'",
		"CREATE VIEW v AS ", "CREATE PROCEDURE p() ", "CREATE FUNCTION f() RETURNS int AS ", "\nGO\n",
	}
	checked, wrong := map[sqlguard.Kind]int{}, 0
	check := func(sql string) {
		for _, dialect := range sqlDialects() {
			cl, err := sqlguard.Classify(dialect, sql)
			if err != nil {
				continue
			}
			got := ReversibilityClass("")
			for kind, least := range map[sqlguard.Kind]ReversibilityClass{
				sqlguard.KindDrop:   Irreversible,
				sqlguard.KindDelete: Recoverable,
			} {
				if !slices.Contains(cl.TopLevelKinds, kind) || hasForeignSign(t, dialect, sql) {
					continue
				}
				if got == "" {
					got = sqlReversibility(sql)
				}
				checked[kind]++
				if reversibilityRank(got) < reversibilityRank(least) {
					if wrong++; wrong <= 20 {
						t.Errorf("sqlReversibility(%q) = %q, but %s finds %v", sql, got, dialect, cl.TopLevelKinds)
					}
				}
			}
		}
	}
	for _, a := range pieces {
		for _, b := range pieces {
			for _, c := range pieces {
				check(a + b + c)
			}
		}
	}
	rnd := rand.New(rand.NewSource(1))
	var b strings.Builder
	for range 400_000 {
		b.Reset()
		for range 4 + rnd.Intn(9) {
			b.WriteString(pieces[rnd.Intn(len(pieces))])
		}
		check(b.String())
	}
	for kind, n := range checked {
		t.Logf("%s: %d", kind, n)
	}
	if wrong > 0 {
		t.Errorf("%d texts have a class that is too weak", wrong)
	}
	if checked[sqlguard.KindDrop] < 10_000 || checked[sqlguard.KindDelete] < 10_000 {
		t.Errorf("too few texts with a write: %v", checked)
	}
}

// hasForeignSign reports whether a sign that the grammar of the dialect's server
// does not allow there stands outside quotes and comments.
func hasForeignSign(t *testing.T, dialect, sql string) bool {
	has := func(sql string, opts lexer.Options, signs ...string) bool {
		return slices.ContainsFunc(lexer.LexOpen(sql, opts), func(tok lexer.Token) bool {
			return tok.Kind == lexer.TokOther && slices.Contains(signs, tok.Val)
		})
	}
	switch dialect {
	case "postgres":
		return has(sql, lexer.PostgresOptions, "`", `\`) ||
			slices.ContainsFunc(lexer.SplitStatements(lexer.LexOpen(sql, lexer.PostgresOptions), false), func(stmt []lexer.Token) bool {
				open := 0
				return slices.ContainsFunc(stmt, func(tok lexer.Token) bool {
					if tok.Kind == lexer.TokOther && tok.Val == "[" {
						open++
					} else if tok.Kind == lexer.TokOther && tok.Val == "]" {
						open--
					}
					return open < 0
				})
			})
	case "sqlite":
		return has(sql, lexer.SQLiteOptions, "]", `\`)
	case "mssql":
		// A batch with a statement that starts with no word, as in 1DROP TABLE t, does not run.
		return has(sql, lexer.MSSQLOptions, "]", "`", `\`, "$") ||
			slices.ContainsFunc(lexer.SplitStatements(lexer.LexOpen(sql, lexer.MSSQLOptions), true), func(stmt []lexer.Token) bool {
				return !stmt[0].IsIdent() && stmt[0].Kind != lexer.TokLParen
			})
	case "mysql":
		servers, err := lexer.MySQLServers(sql)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(servers, func(server lexer.MySQLServer) bool {
			reading, _ := server.Read(sql, lexer.MySQLOptions)
			return has(reading, lexer.MySQLOptions, "[", "]", `\`)
		})
	}
	t.Fatalf("no signs for dialect %q", dialect)
	return false
}

// Every parser rejects a text with an open quote or comment. A client can still
// run what stands before it, so the parsers have to judge that part.
func TestSQLReversibilityOfRejectedText(t *testing.T) {
	eachParserSet(t, func(t *testing.T) {
		for _, open := range []string{"SELECT 'a", `SELECT "a`, "SELECT 1 /* a", "SELECT a FROM t WHERE b = 'it's'"} {
			for _, tc := range []struct {
				before string
				want   ReversibilityClass
			}{
				{"", Reversible},
				{"\t", Reversible},
				{"-- a\n", Reversible},
				{"/* a */ ", Reversible},
				{"WITH x AS (SELECT 1) ", Reversible},
				{"CALL p() \\g\n", Unknown},
				{"CALL p()\\G ", Unknown},
				{"KILL 5\\G ", Unknown},
				{"SHUTDOWN \\g\n", Unknown},
				{"VACUUM\n", Unknown},
				{"EXEC p\n", Unknown},
				{"p 1\n", Unknown},
				{"DELIMITER //\nCALL p()//\n", Unknown},
				{"SELECTED ", Unknown},
				{"DROP TABLE t \\g\n", Irreversible},
			} {
				if got := sqlReversibility(tc.before + open); got != tc.want {
					t.Errorf("sqlReversibility(%q) = %q, want %q", tc.before+open, got, tc.want)
				}
			}
		}
		for sql, want := range map[string]ReversibilityClass{
			"SELECT* FROM t WHERE a = 'a":                      Reversible,
			"SELECT'a":                                         Reversible,
			"INSERT INTO t VALUES ('a":                         Recoverable,
			"DELETE FROM t WHERE id = 1 /*":                    Recoverable,
			"CALL p() \\g\nINSERT INTO t VALUES ('a":           Unknown,
			"CALL p() \\g\nCREATE TABLE t (a int) \\g\n'":      Unknown,
			"CALL p() \\g\nDELETE FROM t WHERE id = 1 \\g\n/*": Unknown,
			"CALL p() \\g\nDELETE FROM t \\g\n/*":              Irreversible,
			"WITH d AS (DELETE FROM t WHERE id = 1 RETURNING *) SELECT * FROM d \\g\nSELECT 'a":  Irreversible,
			"WITH d AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM d \\g\n/*":           Irreversible,
			"WITH d AS (UPDATE t SET a = 1) UPDATE u SET a = 2 WHERE id = 1 \\g\nSELECT 'a":      Irreversible,
			"WITH d AS (DELETE FROM t RETURNING *) INSERT INTO u SELECT * FROM d \\g\nSELECT 'a": Irreversible,
			"WITH d AS (DELETE FROM t RETURNING *) INSERT INTO u SELECT * FROM d \\g\nSELECT `a": Irreversible,
			"WITH d AS (INSERT INTO t VALUES (1)) VALUES (1) \\g\nSELECT 'a":                     Irreversible,
		} {
			if got := sqlReversibility(sql); got != want {
				t.Errorf("sqlReversibility(%q) = %q, want %q", sql, got, want)
			}
		}
	})
}
