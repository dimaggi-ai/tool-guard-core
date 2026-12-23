package lite_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

// A server skips a version comment that is newer than itself, so SQL can hide
// behind one from a reader that always executes it, and in one from a reader
// that always skips it. The classifier must report both.
func TestMySQLVersionCommentReadings(t *testing.T) {
	cases := []struct {
		name, sql string
		kinds     []sqlguard.Kind
		tables    []string
		functions []string
		readOnly  bool
	}{
		{
			name:  "quote in a skipped comment hides a statement",
			sql:   "SELECT /*!99999 '*/ 1; DELETE FROM users -- ' */",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "quote in a skipped comment hides a table",
			sql:   "SELECT /*!99999 '*/ password FROM mysql.user -- ' */",
			kinds: []sqlguard.Kind{"SELECT"}, tables: []string{"mysql.user"}, readOnly: true,
		},
		{
			name:  "quote in a skipped comment hides a function",
			sql:   "SELECT /*!99999 '*/ load_file(0x2f) -- ' */",
			kinds: []sqlguard.Kind{"SELECT"}, functions: []string{"load_file"},
		},
		{
			name:  "keyword in a skipped comment",
			sql:   "/*!99999 SELECT */ DELETE FROM users",
			kinds: []sqlguard.Kind{"DELETE", "SELECT"}, tables: []string{"users"},
		},
		{
			name:  "open parenthesis in a skipped comment",
			sql:   "/*!99999 SELECT 1 FROM a WHERE b IN ( */ DELETE FROM users",
			kinds: []sqlguard.Kind{"DELETE", "SELECT"}, tables: []string{"a", "users"},
		},
		{
			// A server that takes five digits reads "9 SELECT DELETE FROM users".
			name:  "six digits",
			sql:   "/*!999999 SELECT */ DELETE FROM users",
			kinds: []sqlguard.Kind{"DELETE", "OTHER", "SELECT"}, tables: []string{"users"},
		},
		{
			name:  "MariaDB comment with a version",
			sql:   "/*M!999999 SELECT */ DELETE FROM users",
			kinds: []sqlguard.Kind{"DELETE", "SELECT"}, tables: []string{"users"},
		},
		{
			name:  "MariaDB comment",
			sql:   "/*M! SELECT */ DELETE FROM users",
			kinds: []sqlguard.Kind{"DELETE", "SELECT"}, tables: []string{"users"},
		},
		{
			name:  "lower-case m is an ordinary comment",
			sql:   "/*m! SELECT */ DELETE FROM users",
			kinds: []sqlguard.Kind{"DELETE"}, tables: []string{"users"},
		},
		{
			name:  "write in a comment for a newer server",
			sql:   "SELECT 1 /*!80000 ; DELETE FROM users */",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "write only between two versions",
			sql:   "SELECT 1 /*!80000 ; DELETE FROM /*!80400 '*/ users -- ' */ x\n */",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "control character after two dashes",
			sql:   "SELECT 1 --\x01 '\n; DELETE FROM users -- '",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "two dashes before a closer",
			sql:   "SELECT 1 /*!50000 --*/1; DELETE FROM users",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "two dashes before an opener",
			sql:   "SELECT 1 --/*!50000 1*/; DELETE FROM users",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "two dashes before a skipped comment",
			sql:   "SELECT 1 --/*!99999 x*/1; DELETE FROM users",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "two dashes and a version comment before INTO OUTFILE",
			sql:   "SELECT 1 /*!50000 --*/ 1 INTO OUTFILE '/tmp/x'",
			kinds: []sqlguard.Kind{"SELECT"},
		},
		{
			name:  "two dashes and a version comment before a table",
			sql:   "SELECT id FROM users WHERE 1=1--/*!50000 1*/ UNION SELECT user FROM mysql.user",
			kinds: []sqlguard.Kind{"SELECT"}, tables: []string{"users", "mysql.user"}, readOnly: true,
		},
		{
			name:  "ANSI_QUOTES hides a table",
			sql:   `SELECT "a\" FROM mysql.user -- "`,
			kinds: []sqlguard.Kind{"SELECT"}, tables: []string{"mysql.user"}, readOnly: true,
		},
		{
			name:  "ANSI_QUOTES reading survives an unclosed one",
			sql:   "SELECT \"a\\\"; DELETE FROM users -- \"\n/*!99999 \"x\\\"\" */",
			kinds: []sqlguard.Kind{"SELECT", "DELETE"}, tables: []string{"users"},
		},
		{
			name:  "ordinary use stays read-only",
			sql:   "SELECT /*!40001 SQL_NO_CACHE */ * FROM users",
			kinds: []sqlguard.Kind{"SELECT"}, tables: []string{"users"}, readOnly: true,
		},
		{
			name:  "every supported server executes an old version",
			sql:   "/*!50000 SELECT */ 1",
			kinds: []sqlguard.Kind{"SELECT"}, readOnly: true,
		},
		{
			name:  "statement only for newer servers",
			sql:   "/*!80000 SELECT a FROM t */",
			kinds: []sqlguard.Kind{"SELECT"}, tables: []string{"t"}, readOnly: true,
		},
		{
			name:  "hint for newer servers",
			sql:   "SELECT a FROM t /*!80000 FORCE INDEX (i) */ WHERE b = 'x'",
			kinds: []sqlguard.Kind{"SELECT"}, tables: []string{"t"}, readOnly: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl, err := sqlguard.Classify("mysql", tc.sql)
			if err != nil {
				t.Fatalf("%q: %v", tc.sql, err)
			}
			got := slices.Clone(cl.TopLevelKinds)
			want := slices.Clone(tc.kinds)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) || cl.StmtCount != len(want) {
				t.Errorf("%q: kinds %v (%d statements), want %v", tc.sql, cl.TopLevelKinds, cl.StmtCount, tc.kinds)
			}
			if !slices.Equal(cl.Tables, tc.tables) {
				t.Errorf("%q: tables %v, want %v", tc.sql, cl.Tables, tc.tables)
			}
			if !slices.Equal(cl.Functions, tc.functions) && len(tc.functions) > 0 {
				t.Errorf("%q: functions %v, want %v", tc.sql, cl.Functions, tc.functions)
			}
			if cl.ReadOnly != tc.readOnly {
				t.Errorf("%q: read-only %v, want %v", tc.sql, cl.ReadOnly, tc.readOnly)
			}
		})
	}
}

func TestMySQLVersionCommentFailsClosed(t *testing.T) {
	var many strings.Builder
	many.WriteString("SELECT 1")
	for _, v := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
		many.WriteString(" /*!8000" + v + " */ /*!8001" + v + " */")
	}
	for _, sql := range []string{
		"SELECT 1 /*!99999 a",
		"SELECT 1 /*!99999 'a */",
		"/*!99999 WITH */ SELECT 1",
		"/*! */",
		many.String(),
	} {
		if cl, err := sqlguard.Classify("mysql", sql); err == nil {
			t.Errorf("%q: no error, got %+v", sql, cl)
		}
	}
}
