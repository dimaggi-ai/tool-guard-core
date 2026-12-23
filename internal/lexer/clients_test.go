package lexer

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// The expected texts are what psql 16 and 18 sent to a server.
func TestPsqlText(t *testing.T) {
	for sql, want := range map[string]string{
		"":                          "",
		"SELECT 1; SELECT 2":        "SELECT 1; SELECT 2",
		"\ufeffSELECT 1":            "SELECT 1",
		`SELECT 1 \g`:               "SELECT 1 ;",
		"SELECT 1\\gx\nSELECT 2":    "SELECT 1;\nSELECT 2",
		"SELECT 1 \\watch 5\n+ 2":   "SELECT 1 ;\n+ 2",
		`SELECT 1 \; SELECT 2 \: 3`: "SELECT 1 ; SELECT 2 : 3",
		`SELECT '\g', "\g", $$\g$$ /* \g */ -- \g`: `SELECT '\g', "\g", $$\g$$ /* \g */ -- \g`,
		// \r removes the statement, and \t changes only the output.
		"SELECT 1; DROP TABLE t \\r\nSELECT 2": "SELECT 1;\nSELECT 2",
		"SELECT 1 \\reset x\n+ 2":              "\n+ 2",
		"SELECT 1 \\t\n+ 2 \\t on\n+ 3":        "SELECT 1 \n+ 2 \n+ 3",
		`SELECT 1 \t\g`:                        "SELECT 1 ;",
		// After a command that does not exist psql skips the rest of the line.
		`SELECT 1 \n \g DROP TABLE t`:                               "SELECT 1 ",
		"UPDATE t SET a = 'don\\'t\\n' WHERE id = 1;\nDROP TABLE u": "UPDATE t SET a = 'don\\'t\nDROP TABLE u",
		"SELECT 1 \\'s;\n\\\\ \\0 \\b \\N;\n\\%;\n\\_ \n\\\";\n+ 5": "SELECT 1 \n\n\n\n\n+ 5",
		"SELECT 1 \\G\n+ 2":                                         "SELECT 1 \n+ 2",
		"DR\\n\nOP TABLE t":                                         "DR\nOP TABLE t",
		"SELECT 1 \\inst].t;\n+ 2 \\e1;\n+ 3 \\g|less":              "SELECT 1 \n+ 2 \n+ 3 ",
		"SELECT 1 \\dt;\n+ 2 \\d+ 'x\n+ 3 \\dave];":                 "SELECT 1 \n+ 2 \n+ 3 ",
		// The server rejects an open parenthesis, except in CREATE RULE.
		"SELECT 1; SELECT (2 \\g\n+ 3": "SELECT 1;\n+ 3",
		"SELECT 1; SELECT (2;":         "SELECT 1;",
		"CREATE RULE r AS ON INSERT TO t DO (DELETE FROM u; SELECT 1); SELECT 2": "CREATE RULE r AS ON INSERT TO t DO (DELETE FROM u; SELECT 1); SELECT 2",
		"SELECT 1; SELECT 'a":   "SELECT 1;",
		"SELECT 1; SELECT 2 /*": "SELECT 1; SELECT 2 /*",
		// The parts of a string over two lines.
		"SELECT E'a\\''\n'b'": "SELECT E'a\\''\n'b'",
		"SELECT 'a'\n'\\'":    "SELECT 'a'\n'\\'",
	} {
		if got, ok := PsqlText(sql); !ok || got != want {
			t.Errorf("PsqlText(%q) = %q, %t, want %q", sql, got, ok, want)
		}
	}
}

// The effect of these commands is in no text, or it depends on the version, the
// settings or the server.
func TestPsqlTextOfOtherCommands(t *testing.T) {
	for _, sql := range []string{
		`SELECT 1 \gset`, `SELECT 1 \gset p_`, `SELECT 1 \gdesc`, `SELECT 1 \gexec`, `SELECT 1 \crosstabview`,
		`SELECT 1 \g out.txt`, `SELECT 1 \g |sh`, `SELECT 1 \g (format=csv)`, `SELECT 1 \g \\ SELECT 2`,
		`SELECT 1 \gx \g`, `SELECT 1 \watch 'x`, `SELECT 1 \watch :x`, `SELECT 1 \watch 5 \\ + 2`,
		`SELECT 1 \r \\ + 2`, "SELECT 1 \\r `x`", `SELECT 1 \t \\ + 2`,
		`\x`, `\echo \\ DROP TABLE t`, `DEL\echo \\ETE FROM t`, `\! ls`, `\i f.sql`, `\copy t FROM f`,
		`\set x 1`, `\set '\123INGLELINE' on`, `\prompt x`, `\if x`, `\bind 1 \g`, `\bind_named s`, `\e`, `\c db`,
		`\q`, `\d t \\ + 1`, "\\d `x`", `\dx\g`, `\d\g`, `\lo_unlink 42`, `\lo_list]`, `\startpipeline`, `\restrict k`, `\timing`, `\zzz`, `\unknown`,
		"SELECT 1\\x\n", "SELECT 1 \x00", "SELECT 1 \\g\vx", "SELECT :LAST_ERROR_MESSAGE;",
		"SELECT E'a'\n'\\'; DROP TABLE t; --'", "SELECT E'a' -- b\n 'c'\n'\\''",
	} {
		if got, ok := PsqlText(sql); ok {
			t.Errorf("PsqlText(%q) = %q and ok", sql, got)
		}
	}
}

// The expected texts are what the clients of MySQL 8.4 and MariaDB 11.4 sent to
// a server, except that a backslash which is not \N is doubled.
func TestMySQLTexts(t *testing.T) {
	for sql, want := range map[string][]string{
		"":                              nil,
		"SELECT 1; SELECT 2":            nil,
		`SELECT 'a\'b', "\g", \N`:       nil,
		`SELECT 1 \g SELECT 2\GSELECT`:  {"SELECT 1 ; SELECT 2;SELECT"},
		`DROP TABLE t \q SELECT 1`:      {"DROP TABLE t ; SELECT 1"},
		"SELECT 1; DROP TABLE t \\c 2":  {"SELECT 1;  2"},
		`DR\pOP TABLE t\s`:              {"DROP TABLE t"},
		"SELECT 1 \\\n+ 2 \\\r\n+ 3 \\": {"SELECT 1 \n+ 2 \r\n+ 3 "},
		// The argument of a command ends at a semicolon or at the end of the line.
		"DROP TABLE t \\r x\n; SELECT 1": {"\n; SELECT 1"},
		"SELECT 1 \\h x ; SELECT 2":      {"SELECT 1  SELECT 2"},
		`SELECT 1; DROP TABLE t \r x`:    {"SELECT 1; "},
		`SELECT 1 \h x`:                  {"SELECT 1 "},
		// An unknown command stays in the SQL and opens no quote.
		`SELECT 1 \"; DROP TABLE t`: {`SELECT 1 \\; DROP TABLE t`},
		`SELECT 1 \'; DROP TABLE t`: {`SELECT 1 \\; DROP TABLE t`},
		`SELECT 1 \zg`:              {`SELECT 1 \\g`},
		// Comments.
		"# it's \\g\nSELECT 1":                        nil,
		"SELECT /*+ a */ 1 /* \\g */":                 nil,
		"SELECT /*+ INDEX(`t` `i`) */ 1; SELECT 2":    nil,
		"SELECT /*+ it's; # -- /* */ 1; SELECT ' '":   nil,
		"SELECT /*+ it's\n b(c)\n d */ 1; SELECT ' '": nil,
		"SELECT 1 /*!50000 + 1 */;":                   nil,
		"--it's\nSELECT 1":                            {"\nSELECT 1"},
		"/* a */ --it's\nSELECT 1":                    {"/* a */ \nSELECT 1"},
		"SELECT 1--it's\n":                            nil,
		// A string in dollar quotes.
		"SELECT $$ ' $$; DROP TABLE t; -- '": {"SELECT ''; DROP TABLE t; -- '"},
		"SELECT $a$ ' $$ $a$, 1$":            {"SELECT '', 1$"},
		"SELECT $$ a; DROP TABLE t":          {"SELECT '"},
		// ANSI_QUOTES in MariaDB.
		`SELECT "a\"; DROP TABLE t; -- "`: nil,
		// Line commands without an effect on the text.
		"use db\nSELECT 1":       {"\nSELECT 1"},
		"status\r\nSELECT 1\ngo": {"\nSELECT 1\ngo"},
		"use db; SELECT 1":       nil,
		// A command stands at the start of a statement.
		"SELECT 1\nsource f.sql\n":      nil,
		"SELECT 1; go":                  nil,
		"SELECT 1; sou/* */rce f.sql;":  nil,
		"SELECT 1; SELECT 'source f' ;": nil,
		// The comment before it ends.
		"/* a */ status\nSELECT 1":      {"/* a */ \nSELECT 1"},
		"/* go */\nSELECT 1":            nil,
		"/* a go \nb; */":               nil,
		"SELECT 1 /* a go\n; */":        nil,
		"SELECT 1; /* a go\nb; */":      nil,
		"SELECT 1\n/* a go\nb; */":      nil,
		"/*!50000 SELECT\n1 */ + 1;":    nil,
		"/*!50000 SELECT 1 */\n+ 1; go": nil,
	} {
		got, ok := MySQLTexts(sql)
		if want = append([]string{sql}, want...); !ok || !slices.Equal(got, want) {
			t.Errorf("MySQLTexts(%q) = %q, %t, want %q", sql, got, ok, want)
		}
	}
}

func TestMySQLTextsOfOtherCommands(t *testing.T) {
	for _, sql := range []string{
		`\! ls`, `\. f.sql`, `SELECT 1 \e`, `\d //`, `\P less`, `\T f`, `\C utf8`,
		"source f.sql\n", "delimiter //\nSELECT 1//", "DELIMITER ;;", "prompt it's\nSELECT 1", "edit", "? x",
		"SYSTEM ls", "tee f", "use a'b\n", "use a -- b\n", "SELECT 1;\nsource f.sql",
		"SELECT 1; source f.sql", "SELECT 1; source f.sql;", "SELECT 1; SOURCE\tf.sql ; SELECT 2", "SELECT 1; tee f\n;",
		"SELECT 1; delimiter ] ;", "use a; system ls;", "SELECT 1; /* a */ source f.sql;", "  source f.sql", "\n\t source f.sql",
		"/* a */ source f.sql", "/* a */\nsource f.sql", "/* a\n */ source f.sql", "/* a *//* b */source f.sql", "-- a\nsource f.sql",
		"/*! */source f.sql", "/*!50000 SELECT 1 */\nstatus\nSELECT 2", "/*!50000 SELECT 1 */ status\nSELECT 2",
		"/* a go\nSELECT 1; -- */", "/* a logo\r\nSELECT 1; -- */", "/* a ? \nSELECT 1; -- */", "/*?\nSELECT 1; -- */",
		"SELECT 1;\n/* a go\nSELECT 1; -- */", "/* a */ /* a go\nSELECT 1; -- */", "/*+ a go\nSELECT 1; -- */", "/*! a go\nSELECT 1; -- */",
		"SELECT 1 /*+ \\g", "SELECT /*+\na;b */ 1", "SELECT 1 /*+ a\nit's */", "SELECT /*+\n`a */ 1", "SELECT /*+\n\"a */ 1",
		"SELECT /*+\n# */ 1", "SELECT /*+\n-- */ 1",
		"SELECT 1 /* /*! */ */", "SELECT 1 /* /*+ */", "SELECT 1 /* /*M! a",
		"SELECT /*! 1; */", "SELECT /*!50000 1 \\g */ 2", "SELECT /*! 1 /*! 2 */ */", "SELECT /*! 1 /* 2 */ */",
		"SELECT 1 --\x01; DROP TABLE t", "DELETE FROM t --/* */ WHERE a = 1",
		"SELECT $$ \\$$; SELECT 1", "SELECT 1 \x00",
	} {
		if got, ok := MySQLTexts(sql); ok {
			t.Errorf("MySQLTexts(%q) = %q and ok", sql, got)
		}
	}
}

func TestClientTextsOfLargeTexts(t *testing.T) {
	row := `INSERT INTO posts VALUES (1, 'It\'s a day\r\nin (May)\n &nbsp;\"C:\\dir\\file\" and more', 'x');`
	for name, sql := range map[string]string{
		"rows of a MySQL dump":    strings.Repeat(row+"\n", 20_000),
		"one row of a MySQL dump": strings.Repeat(row, 20_000),
		"commands":                strings.Repeat("SELECT 1 \\t\n\\g\n", 100_000),
		"commands in one line":    strings.Repeat(`\t`, 500_000),
		"other commands":          strings.Repeat(`\h`, 500_000),
		"commands with arguments": strings.Repeat(`\h a `, 200_000),
		"unknown commands":        strings.Repeat(`\'`, 500_000),
		"names of commands":       strings.Repeat(`\ta`, 500_000),
		"dollar signs":            strings.Repeat("$", 1_000_000),
		"dollar quotes":           strings.Repeat("$a$ ", 250_000),
		"dollar tags":             strings.Repeat("$a", 500_000),
		"dashes":                  strings.Repeat("-", 1_000_000),
		"empty lines":             strings.Repeat("\n", 1_000_000),
		"spaces":                  strings.Repeat(" ", 1_000_000),
		"line commands":           strings.Repeat("use a\n", 200_000),
		"open comments":           strings.Repeat("/*", 500_000),
		"comments":                strings.Repeat("/**/", 250_000),
		"version comments":        strings.Repeat("/*!*/", 200_000),
		"comments and lines":      strings.Repeat("/**/\n", 200_000),
		"statements in one line":  strings.Repeat("a;", 500_000),
		"words in one line":       strings.Repeat("a ", 500_000) + ";",
		"open version comments":   strings.Repeat("/*!", 300_000),
		"open quotes":             strings.Repeat("E'a'\n", 200_000),
		"open parentheses":        strings.Repeat("(", 1_000_000),
	} {
		start := time.Now()
		PsqlText(sql)
		MySQLTexts(sql)
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s: %d bytes took %s", name, len(sql), took)
		} else {
			t.Logf("%s: %d bytes, %s", name, len(sql), took)
		}
	}
}
