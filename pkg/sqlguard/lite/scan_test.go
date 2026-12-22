package lite_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

// Where a number, a word, a string or a comment ends decides which statements
// the server runs. Each case reads differently when that end is one character
// off.
func TestScan_ServerRules(t *testing.T) {
	const bom = "\ufeff"
	cases := []struct {
		dialect, sql, kinds, tables, functions string
	}{
		// A carriage return ends a line comment.
		{"postgres", "SELECT 1 -- x\r; DROP TABLE users", "SELECT DROP", "users", ""},
		{"postgres", "SELECT 1 -- x\rINTO n FROM t", "CREATE", "n t", ""},
		{"postgres", "SELECT 1 -- x\r, pg_read_file('/f')", "SELECT", "", "pg_read_file"},
		{"mssql", "SELECT 1 -- x\rDROP TABLE users", "SELECT DROP", "users", ""},
		{"mysql", "SELECT 1 -- x\r; DROP TABLE users", "SELECT", "", ""},
		{"sqlite", "SELECT 1 -- x\r; DROP TABLE users", "SELECT", "", ""},

		// Whitespace outside ASCII.
		{"mssql", "SELECT 1\u00a0DROP TABLE users", "SELECT DROP", "users", ""},
		{"mssql", "SELECT a\u3000INTO\u3000b FROM t", "CREATE", "b t", ""},
		{"mssql", "SELECT 1\x01DROP\x1fTABLE users", "SELECT DROP", "users", ""},
		{"postgres", "SELECT 1 a\u00a0b FROM t", "SELECT", "t", ""},
		{"sqlite", bom + "DELETE FROM t", "DELETE", "t", ""},
		{"sqlite", "SELECT " + bom + "load_extension('x')", "SELECT", "", "load_extension"},

		// A number ends without a space.
		{"mssql", "SELECT 0xINTO n FROM t", "CREATE", "n t", ""},
		{"mssql", "SELECT 0xAFINTO n FROM t", "CREATE", "n t", ""},
		{"mssql", "SELECT 1eINTO n FROM t", "CREATE", "n t", ""},
		{"mssql", "SELECT 1.5e-INTO n FROM t", "CREATE", "n t", ""},
		{"mssql", "SELECT \u00a31INTO n FROM t", "CREATE", "n t", ""},
		{"mssql", "SELECT \u20ac1INTO n FROM t", "CREATE", "n t", ""},
		{"postgres", "SELECT 1INTO n FROM t", "CREATE", "n t", ""},
		{"postgres", "SELECT 1e1INTO n FROM t", "CREATE", "n t", ""},
		{"postgres", "SELECT .5INTO n FROM t", "CREATE", "n t", ""},
		{"mysql", "SELECT 1INTO FROM t", "SELECT", "t", ""}, // 1INTO is a name
		{"mysql", "SELECT * FROM db.1table", "SELECT", "db.1table", ""},
		{"mysql", "SELECT * FROM 1e, 1e1x", "SELECT", "1e", ""},

		// A name can hold a dollar sign, so no dollar quote starts here.
		{"postgres", "SELECT 1 a$$; DROP TABLE t; --$$", "SELECT DROP", "t", ""},
		{"postgres", "SELECT $$a$$; DROP TABLE t; --$$", "SELECT DROP", "t", ""},

		// The second part of an escape string keeps its escapes.
		{"postgres", "SELECT E'a'\n'\\'' ; DROP TABLE t; --'", "SELECT DROP", "t", ""},
		{"postgres", "SELECT E'a' -- x\n '\\'' ; DROP TABLE t; --'", "SELECT DROP", "t", ""},
		{"postgres", "SELECT 'a'\n'\\' ; DROP TABLE t; --'", "SELECT DROP", "t", ""},

		// Names with Unicode escapes.
		{"postgres", `SELECT U&"pg_\0072ead_file"('/f')`, "SELECT", "", "pg_read_file"},
		{"postgres", `SELECT U&"pg_\+000072ead_file"('/f')`, "SELECT", "", "pg_read_file"},
		{"postgres", `SELECT U&"pg_!0072ead_file" UESCAPE '!' ('/f')`, "SELECT", "", "pg_read_file"},
		{"postgres", `SELECT * FROM U&"\0075sers"`, "SELECT", "users", ""},
		{"postgres", `SELECT * FROM U&"a\\b"`, "SELECT", `a\b`, ""},

		// Operators next to a name.
		{"postgres", "SELECT 1 #f(1), @g(2), 1#h(3)", "SELECT", "", "f g h"},

		// Variables, string names and backticks in SQLite.
		{"sqlite", "SELECT $a(');DELETE FROM t;--')", "SELECT DELETE", "t", ""},
		{"sqlite", "SELECT $a::b(');DELETE FROM t;--')", "SELECT DELETE", "t", ""},
		{"sqlite", "SELECT * FROM 'users'", "SELECT", "users", ""},
		{"sqlite", "SELECT * FROM t AS 'a', users", "SELECT", "t users", ""},
		{"sqlite", "SELECT * FROM `users` JOIN `b` ON 1", "SELECT", "users b", ""},

		// Keywords have only ASCII letters.
		{"postgres", "\u017fELECT 1", "OTHER", "", ""},
	}
	for _, tc := range cases {
		cl, err := sqlguard.Classify(tc.dialect, tc.sql)
		if err != nil {
			t.Errorf("%s: %q: %v", tc.dialect, tc.sql, err)
			continue
		}
		if got := strings.Trim(fmt.Sprint(cl.TopLevelKinds), "[]"); got != tc.kinds {
			t.Errorf("%s: %q: kinds %q, want %q", tc.dialect, tc.sql, got, tc.kinds)
		}
		if !(tableCase{tables: tc.tables}).matches(cl.Tables) {
			t.Errorf("%s: %q: tables %q, want %q", tc.dialect, tc.sql, cl.Tables, tc.tables)
		}
		if got := slices.Sorted(slices.Values(cl.Functions)); !slices.Equal(got, strings.Fields(tc.functions)) {
			t.Errorf("%s: %q: functions %q, want %q", tc.dialect, tc.sql, got, tc.functions)
		}
	}
}

// MySQL reads these numbers up to INTO, so each statement writes a file.
func TestScan_MySQLNumberBeforeInto(t *testing.T) {
	for _, number := range []string{"1e0", "1.", ".5", "1.5E+3"} {
		sql := "SELECT " + number + "INTO OUTFILE '/x'"
		cl, err := sqlguard.Classify("mysql", sql)
		if err != nil {
			t.Errorf("%q: %v", sql, err)
			continue
		}
		if !cl.UsesProgram || cl.ReadOnly || len(cl.Tables) != 0 {
			t.Errorf("%q: %+v", sql, cl)
		}
	}
}
