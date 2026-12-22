package lexer

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestStripCommentsAndStrings_PreservesQuotedIdentsAndLength(t *testing.T) {
	cases := []struct {
		name      string
		sql       string
		opts      Options
		wantSubst string // substring that must remain visible
	}{
		{
			name:      "postgres quoted function",
			sql:       `SELECT "pg_read_file"('/etc/passwd')`,
			opts:      PostgresOptions,
			wantSubst: `"pg_read_file"`,
		},
		{
			name:      "postgres E-string smuggling",
			sql:       `SELECT E'\''; DELETE FROM users -- '`,
			opts:      PostgresOptions,
			wantSubst: `; DELETE FROM users`,
		},
		{
			name:      "mysql backslash string smuggling",
			sql:       `SELECT '\''; DELETE FROM users -- '`,
			opts:      MySQLOptions,
			wantSubst: `; DELETE FROM users`,
		},
		{
			name:      "mysql executable comment unwrapped",
			sql:       `SELECT 1 /*!50000 ; DELETE FROM users */`,
			opts:      MySQLOptions,
			wantSubst: `; DELETE FROM users`,
		},
		{
			name:      "mysql backtick table",
			sql:       "SELECT * FROM `mysql`.`user`",
			opts:      MySQLOptions,
			wantSubst: "`mysql`.`user`",
		},
		{
			name:      "mssql bracket table",
			sql:       `SELECT * FROM [dbo].[users]`,
			opts:      MSSQLOptions,
			wantSubst: `[dbo].[users]`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StripCommentsAndStrings(tc.sql, tc.opts)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.sql) {
				t.Errorf("byte length changed: got %d, want %d", len(got), len(tc.sql))
			}
			if !strings.Contains(got, tc.wantSubst) {
				t.Errorf("stripped %q does not contain %q", got, tc.wantSubst)
			}
		})
	}
}

func TestStripCommentsAndStrings_UnclosedErrors(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		opts Options
	}{
		{"unclosed string", `SELECT 'abc`, PostgresOptions},
		{"unclosed E-string", `SELECT E'abc\'`, PostgresOptions},
		{"unclosed dollar quote", `SELECT $tag$ abc`, PostgresOptions},
		{"unclosed double quote", `SELECT "abc`, PostgresOptions},
		{"unclosed backtick", "SELECT `abc", MySQLOptions},
		{"unclosed bracket", `SELECT [abc`, MSSQLOptions},
		{"unclosed doubled bracket", `SELECT [abc]]`, MSSQLOptions},
		{"unclosed block comment", `SELECT /* abc`, PostgresOptions},
		{"unclosed nested block comment", `SELECT /* a /* b */`, PostgresOptions},
		{"unclosed mysql exec comment", `SELECT 1 /*!50000 ; DELETE FROM u`, MySQLOptions},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := StripCommentsAndStrings(tc.sql, tc.opts)
			var ue UnclosedError
			if !errors.As(err, &ue) {
				t.Errorf("expected UnclosedError for %q, got %v", tc.sql, err)
			}
			_, lexErr := Lex(tc.sql, tc.opts)
			if !errors.As(lexErr, &ue) {
				t.Errorf("Lex: expected UnclosedError for %q, got %v", tc.sql, lexErr)
			}
		})
	}
}

func TestKeywordPastWith_PG14SearchCycleAndNested(t *testing.T) {
	cases := []struct {
		sql    string
		wantKW string
		wantOK bool
	}{
		{
			sql:    "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n < 5) SEARCH DEPTH FIRST BY n SET ordercol DELETE FROM users",
			wantKW: "DELETE",
			wantOK: true,
		},
		{
			sql:    "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n < 5) CYCLE n SET is_cycle USING path SELECT * FROM t",
			wantKW: "SELECT",
			wantOK: true,
		},
		{
			sql:    "WITH a AS (SELECT 1), b AS (SELECT 2) (SELECT * FROM a UNION SELECT * FROM b)",
			wantKW: "SELECT",
			wantOK: true,
		},
		{
			sql:    `WITH "a" AS (SELECT 1), "b" AS (SELECT 2) (WITH "c" AS (SELECT 3) DELETE FROM users)`,
			wantKW: "DELETE",
			wantOK: true,
		},
		{
			sql:    "WITH x AS (SELECT 1) ;",
			wantKW: "",
			wantOK: false,
		},
	}
	for _, tc := range cases {
		tokens, err := Lex(tc.sql, PostgresOptions)
		if err != nil {
			t.Fatalf("lex %q: %v", tc.sql, err)
		}
		stmts := SplitStatements(tokens, false)
		kw, ok := KeywordPastWith(stmts[0])
		if ok != tc.wantOK || kw != tc.wantKW {
			t.Errorf("%q: got (%q, %v), want (%q, %v)", tc.sql, kw, ok, tc.wantKW, tc.wantOK)
		}
	}
}

func TestSplitBatches(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want []string
	}{
		{"", nil},
		{"SELECT 1; SELECT go", nil},
		{"SELECT 1 GO", nil},
		{"GO", nil},
		{"SELECT 1\nGO\nSELECT 2", []string{"SELECT 1\n", "\nSELECT 2"}},
		{"a\ngo 5\nb\nGo", []string{"a\n", "\nb\n"}},
		{"GO\n:r x\nGO\n-- c\nGO\n", []string{"\n:r x\n"}},
		{"a /* 1\n2 */ GO /* 3\n4 */ b", []string{"a /* 1\n2 */ ", " /* 3\n4 */ b"}},
		{"a -- GO\n/*\nGO\n*/ b\nGO;\n'\nGO\n' [\nGO\n]", nil},
		{"a\nGO\nit's\nGO\nb", []string{"a\n", "\nit's\nGO\nb"}},
		{"a\nGO\n'b", []string{"a\n", "\n'b"}},
		{"\u00a0GO\u00a02\nb", []string{"\nb"}},
	} {
		if got := SplitBatches(tc.sql); !slices.Equal(got, tc.want) {
			t.Errorf("SplitBatches(%q) = %q, want %q", tc.sql, got, tc.want)
		}
	}
}

func TestClientCommands(t *testing.T) {
	client := func(opts Options, wholeLine bool) Options {
		opts.ClientCommands, opts.WholeLineCommands = true, wholeLine
		return opts
	}
	psql, psqlLine := client(PostgresOptions, false), client(PostgresOptions, true)
	mysql, ansi := client(MySQLOptions, false), client(MySQLANSIOptions, false)
	for _, tc := range []struct {
		opts Options
		sql  string
		want []string
	}{
		{psql, "", nil},
		{psql, `SELECT 1 \g`, []string{"SELECT 1"}},
		{psql, "SELECT 1 \\g\nSELECT 2 \\gx\nSELECT 3", []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{psql, "SELECT 1 \\gset x y\n\\g\nSELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{psql, "DROP TABLE t \\r\nSELECT 1", []string{"DROP TABLE t", "SELECT 1"}},
		{psql, `SELECT 1 \g DROP TABLE t`, []string{"SELECT 1"}},
		{psql, `SELECT 1 \g x \\ SELECT 2 \watch 5`, []string{"SELECT 1", "SELECT 2"}},
		{psqlLine, `SELECT 1 \g x \\ SELECT 2 \watch 5`, []string{"SELECT 1"}},
		{psql, `SELECT 1 \g '\\' "\\" \\ SELECT 2`, []string{"SELECT 1", "SELECT 2"}},
		{psql, `SELECT 1 \g 'it\'s \\' \\ SELECT 2`, []string{"SELECT 1", "SELECT 2"}},
		{psql, "SELECT 1 \\g 'a \\\\ x\nSELECT 2 \\g \"a\\\nSELECT 3", []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{psql, "DROP \\x\nTABLE \\zzz 'a\nt", []string{"DROP TABLE t"}},
		{psql, `DROP TABLE t \G 'a`, []string{"DROP TABLE t"}},
		{psql, `DROP TABLE t \ g 'a`, []string{"DROP TABLE t"}},
		{psql, `DROP TABLE t \'a`, []string{"DROP TABLE t"}},
		{psql, `DROP TABLE t \`, []string{"DROP TABLE t"}},
		{psql, `SELECT 1 \; SELECT 2 \: 3`, []string{"SELECT 1", `SELECT 2 \ : 3`}},
		{psql, `SELECT '\g', "\g", $$\g$$ /* \g */ -- \g`, []string{`SELECT \g , \g , \g`}},
		{mysql, `SELECT 1 \g SELECT 2\GSELECT 3`, []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{mysql, `SELECT 1 \p SELECT \N \c DROP TABLE t`, []string{`SELECT 1 SELECT \ N`, "DROP TABLE t"}},
		{mysql, "DROP TABLE t \\! it's; SELECT 1 \\P it's\n, 2", []string{"DROP TABLE t", "SELECT 1 , 2"}},
		{mysql, `SELECT '\g', "\g" # \g`, []string{`SELECT g , g`}},
		{mysql, `SELECT 1 \`, []string{`SELECT 1 \`}},
		{ansi, `SELECT 1 \G SELECT 2`, []string{"SELECT 1", "SELECT 2"}},
		{PostgresOptions, `SELECT 1 \g SELECT 2`, []string{`SELECT 1 \ g SELECT 2`}},
	} {
		tokens, err := Lex(tc.sql, tc.opts)
		if err != nil {
			t.Fatalf("Lex(%q): %v", tc.sql, err)
		}
		if got := statementTexts(SplitStatements(tokens, false)); !slices.Equal(got, tc.want) {
			t.Errorf("statements of %q = %q, want %q", tc.sql, got, tc.want)
		}
	}
}

func TestSplitSQLiteLines(t *testing.T) {
	for sql, want := range map[string][]string{
		"": nil,
		"SELECT 1\n/\nSELECT 2 / 3\nGO -- c\n / /* c */\nSELECT 4": {"SELECT 1", "SELECT 2 / 3", "SELECT 4"},
		"SELECT 1\ngo 5\nSELECT 2\n/ 2\n":                          {"SELECT 1 go 5 SELECT 2 / 2"},
	} {
		tokens, err := Lex(sql, SQLiteOptions)
		if err != nil {
			t.Fatal(err)
		}
		if got := statementTexts(SplitSQLiteLines(tokens)); !slices.Equal(got, want) {
			t.Errorf("SplitSQLiteLines(%q) = %q, want %q", sql, got, want)
		}
	}
}

func statementTexts(stmts [][]Token) []string {
	var out []string
	for _, stmt := range stmts {
		var words []string
		for _, tok := range stmt {
			words = append(words, tok.Val)
		}
		out = append(out, strings.Join(words, " "))
	}
	return out
}

func TestLex_PathologicalLargeInputsLinear(t *testing.T) {
	r := strings.Repeat
	cases := []string{
		"SELECT " + r("a,", 100_000) + "a FROM t",
		"SELECT " + r("(", 20_000) + "1" + r(")", 20_000),
		"SELECT 1 " + r("/* noise */", 100_000),
		"SELECT " + r("'aaaa',", 50_000) + "1",
		r("SELECT 1;", 50_000) + "DROP TABLE t",
	}
	for _, sql := range cases {
		tokens, err := Lex(sql, PostgresOptions)
		if err != nil {
			t.Fatalf("unexpected error on large input (len=%d): %v", len(sql), err)
		}
		if len(tokens) == 0 {
			t.Fatalf("expected non-empty tokens")
		}
	}
}

func TestCloseText(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		opts Options
		want string
	}{
		{"SELECT 1", PostgresOptions, "SELECT 1"},
		{"SELECT 'a', 'b", PostgresOptions, "SELECT 'a', ''"},
		{`SELECT "a`, PostgresOptions, "SELECT ''"},
		{"SELECT $b$ a", PostgresOptions, "SELECT ''"},
		{"SELECT 1 /* a /* b */", PostgresOptions, "SELECT 1 "},
		{"SELECT 1 /* a /* b */", MySQLOptions, "SELECT 1 /* a /* b */"},
		{"SELECT [a", MSSQLOptions, "SELECT ''"},
		{"SELECT [a", MySQLOptions, "SELECT [a"},
		{"SELECT `a", MySQLOptions, "SELECT ''"},
		{`SELECT 'a\'`, MySQLOptions, "SELECT ''"},
		{`SELECT 'a\'`, PostgresOptions, `SELECT 'a\'`},
		{"SELECT 1 /*!50000 a", MySQLOptions, "SELECT 1 /*!50000 a"},
	} {
		if got := CloseText(tc.sql, tc.opts); got != tc.want {
			t.Errorf("CloseText(%q) = %q, want %q", tc.sql, got, tc.want)
		}
	}
}
