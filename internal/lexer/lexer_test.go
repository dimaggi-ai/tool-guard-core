package lexer

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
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
	mysql, ansi := MySQLOptions, MySQLANSIOptions
	mysql.ClientCommands, ansi.ClientCommands = true, true
	for _, tc := range []struct {
		opts Options
		sql  string
		want []string
	}{
		{mysql, "", nil},
		{mysql, `SELECT 1 \g SELECT 2\GSELECT 3`, []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{mysql, `SELECT 1 \p SELECT \N \c DROP TABLE t`, []string{`SELECT 1 SELECT \ N`, "DROP TABLE t"}},
		{mysql, `DROP TABLE t \q SELECT 1`, []string{"DROP TABLE t", "SELECT 1"}},
		{mysql, "DROP TABLE t \\! it's; SELECT 1 \\P it's\n, 2", []string{"DROP TABLE t", "SELECT 1 , 2"}},
		{mysql, `SELECT '\g', "\g" # \g`, []string{`SELECT g , g`}},
		{mysql, `SELECT 1 \`, []string{`SELECT 1 \`}},
		{ansi, `SELECT 1 \G SELECT 2`, []string{"SELECT 1", "SELECT 2"}},
		{mysql, "SELECT 1 \\gset p_\nSELECT 2 \\gx\nSELECT 3 \\g out.txt\n", []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{mysql, `SELECT 1 \g DROP TABLE t`, []string{"SELECT 1", "DROP TABLE t"}},
		{mysql, `SELECT 1 \gDROP TABLE t`, []string{"SELECT 1", "DROP TABLE t"}},
		{mysql, `SELECT 1 \gDROP/**/TABLE/**/t`, []string{"SELECT 1", "DROP TABLE t"}},
		{mysql, `SELECT 1 \g DROP/**/TABLE/**/t`, []string{"SELECT 1", "DROP TABLE t"}},
		{mysql, "SELECT 1 \\g DROP\fTABLE\fd.t", []string{"SELECT 1", "DROP TABLE d . t"}},
		{mysql, `SELECT 1 \gDELETE/**/FROM/**/t`, []string{"SELECT 1", "DELETE FROM t"}},
		{mysql, `SELECT 1 \gset/**/global/**/a=0`, []string{"SELECT 1", "set global a = 0"}},
		{mysql, `SELECT 1 \gset a=0`, []string{"SELECT 1", "set a = 0"}},
		{mysql, `SELECT 1 \gexecute s`, []string{"SELECT 1", "execute s"}},
		{mysql, "SELECT 1 \\gexec\nSELECT 2 \\gdesc\nSELECT 3 \\g |less", []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{mysql, `SELECT 'a\'b' \p`, []string{`SELECT a'b <command>`}},
		{mysql, `SELECT 'a\'b' \g SELECT 1 \p`, []string{`SELECT a'b`, "SELECT 1"}},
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

func TestPsqlStatements(t *testing.T) {
	for sql, want := range map[string][]string{
		"":                                                     nil,
		"SELECT 1; SELECT 2":                                   {"SELECT 1", "SELECT 2"},
		`SELECT 1 \g`:                                          {"SELECT 1"},
		"SELECT 1 \\g\nSELECT 2 \\gx\nSELECT 3":                {"SELECT 1", "SELECT 2", "SELECT 3"},
		"SELECT 1 \\gset x y\n\\g\nSELECT 2":                   {"SELECT 1", "SELECT 2"},
		"DROP TABLE t \\r\nSELECT 1":                           {"DROP TABLE t", "SELECT 1"},
		`SELECT 1 \g DROP TABLE t`:                             {"SELECT 1"},
		`SELECT 1 \g x \\ SELECT 2 \watch 5`:                   {"SELECT 1", "SELECT 2"},
		`SELECT 1 \g '\\' "\\" \\ SELECT 2`:                    {"SELECT 1", "SELECT 2"},
		`SELECT 1 \g 'it\'s \\' \\ SELECT 2`:                   {"SELECT 1", "SELECT 2"},
		"SELECT 1 \\g 'a \\\\ x\nSELECT 2 \\g \"a\\\nSELECT 3": {"SELECT 1", "SELECT 2", "SELECT 3"},
		"DROP \\x\nTABLE \\zzz 'a\nt":                          {"DROP TABLE t"},
		`DROP TABLE t \G 'a`:                                   {"DROP TABLE t"},
		`DROP TABLE t \ g 'a`:                                  {"DROP TABLE t"},
		`DROP TABLE t \'a`:                                     {"DROP TABLE t"},
		`DROP TABLE t \`:                                       {"DROP TABLE t"},
		`SELECT 1 \; SELECT 2 \: 3`:                            {"SELECT 1", "SELECT 2 : 3"},
		`SELECT '\g', "\g", $$\g$$ /* \g */ -- \g`:             {`SELECT \g , \g , \g`},
		// The arguments of a command end at the next one.
		"DROP TABLE t \\x \\g\n'a":      {"DROP TABLE t"},
		"DROP TABLE t \\bind \\g\n'a":   {"DROP TABLE t"},
		"DROP TABLE t \\q\n'a":          {"DROP TABLE t"},
		`SELECT 1 \x \; SELECT 2 \g 'a`: {"SELECT 1", "SELECT 2"},
		// Text after \\ is SQL, unless the command before it failed.
		`SELECT \x \\ 1`:           {"SELECT 1", "SELECT"},
		`SELECT \x \\ 1 \y \\ + 2`: {"SELECT", "SELECT 1 + 2", "SELECT 1"},
		// No command starts with the letter of a MySQL escape.
		`SELECT 1 \n \\ + 2`: {"SELECT 1"},
		"SELECT 1 \\'s \\\\ + 2\n\\0 \\\\ + 3\n\\% \\\\ + 4\n+ 5": {"SELECT 1 + 5"},
		// Without its rest of the line the comment stays open.
		"SELECT 1 \\x \\\\ /*\n+ 2 */": {"SELECT 1", "SELECT 1 + 2 * /"},
		// psql runs or skips a branch.
		"SELECT 1\n\\if x\n+ 2\n\\endif\n+ 3":              {"SELECT 1 + 2 + 3", "SELECT 1 + 3"},
		"SELECT 1\n\\if x\n+ 2\n\\else\n+ 3\n\\endif\n+ 4": {"SELECT 1 + 2 + 3 + 4", "SELECT 1 + 2 + 4", "SELECT 1 + 3 + 4", "SELECT 1 + 4"},
		"DROP\n\\if x\nfoo \\x\n\\endif\nTABLE t":          {"DROP foo TABLE t", "DROP TABLE t"},
		"\\endif\nSELECT 1 \\else":                         {"SELECT 1"},
		// The server rejects an open parenthesis, and psql never ends the quote.
		`SELECT (1 \g SELECT 2) \g`: nil,
		`SELECT 1 \x \\ 'a`:         {"SELECT 1"},
		// A client command after an escaped quote.
		"SELECT 'a\\' \\x\n":           {`SELECT a\ <command>`},
		"SELECT 'a\\' \\x\n\\x\n":      {`SELECT a\ <command>`},
		"SELECT 'a\\' \\gx\nSELECT 1":  {`SELECT a\`, "SELECT 1"},
		"SELECT 'a\\'; SELECT 1 \\x\n": {`SELECT a\`, "SELECT 1"},
		// Commands that read the lines after them.
		"SELECT 1 \\prompt x\n'a\n+ 2":                       {"SELECT 1 + 2"},
		"SELECT 1 \\password\n'a\n\"b\n+ 2":                  {"SELECT 1 + 2"},
		"\\copy t from stdin\nit's\n\\.\nSELECT 1":           {"SELECT 1"},
		"COPY t FROM STDIN;\nit's\n\\.\r\nSELECT 1":          {"COPY t FROM STDIN", "SELECT 1"},
		"COPY t FROM STDIN; SELECT\nit's\n\\.\n1":            {"COPY t FROM STDIN", "SELECT 1"},
		"COPY t FROM STDIN\n;SELECT 2; SELECT\nit's\n\\.\n1": {"COPY t FROM STDIN", "SELECT 2", "SELECT 1"},
		"COPY t FROM STDIN \\g\nit's\n\\.\nSELECT 1":         {"COPY t FROM STDIN", "SELECT 1"},
		"COPY t FROM STDIN;\n\\.":                            {"COPY t FROM STDIN"},
		// The text from a file or an editor comes before or in place of the
		// statement.
		"SELECT 1 \\i -\nSELECT 2;\n'a": {"SELECT 1", "SELECT 1 SELECT 2", "SELECT 2"},
		"SELECT 1 \\e\nSELECT 2":        {"SELECT 1", "SELECT 1 SELECT 2", "SELECT 2"},
		// Readings with the same words can differ in what the server accepts.
		"UPDATE t SET a = \\x \\\\ 1 \\y\n\\g":            {"UPDATE t SET a =", "UPDATE t SET a = 1"},
		"INSERT INTO t (a) VALUES (1 \\x \\\\ ) \\y\n\\g": {"INSERT INTO t ( a ) VALUES ( 1 )"},
		"INSERT INTO t SELECT 1 WHERE 2 = \\x \\\\ 2 \\y\n\\g": {
			"INSERT INTO t SELECT 1 WHERE 2 =", "INSERT INTO t SELECT 1 WHERE 2 = 2"},
		"INSERT INTO t SELECT 'a\\' WHERE 2 = \\x \\\\ 2 \\y\n\\g": {
			`INSERT INTO t SELECT a\ WHERE 2 = <command>`, `INSERT INTO t SELECT a\ WHERE 2 = <command> 2`},
		"INSERT INTO t VALUES (a \\x \\\\ [1] \\y\n) \\g": {
			"INSERT INTO t VALUES ( a )", "INSERT INTO t VALUES ( a [ 1 ] )"},
	} {
		stmts, _, ok := PsqlStatements(sql)
		got := statementTexts(stmts)
		slices.Sort(got)
		slices.Sort(want)
		if !ok || !slices.Equal(slices.Compact(got), want) {
			t.Errorf("PsqlStatements(%q) = %q, %t, want %q", sql, got, ok, want)
		}
	}
}

// When psql can read more statements than the ones returned, the words that it
// can read outside quotes and comments tell what they can start with.
func TestPsqlStatementsWords(t *testing.T) {
	for _, tc := range []struct {
		sql   string
		words string
		ok    bool
	}{
		{`SELECT a \g`, "", true},
		{"SELECT a \\gset p_\nSELECT b \\gx\nSELECT c \\g out.txt \\\\ SELECT d \\x \\y", "", true},
		{`SELECT 'a\'; DROP TABLE \g (x`, "SELECT DROP TABLE", true},
		{`SELECT 'a\'; DROP TABLE \gx (x`, "SELECT DROP TABLE", true},
		{`SELECT 'a' \g '\050x'`, "SELECT", true},
		{`SELECT "a" \g :x`, "SELECT", true},
		{"SELECT a \\g `x`", "SELECT a", true},
		{"SELECT 'b' \\parse x\n/* c */ d -- e", "SELECT d", true},
		{"SELECT a \\restrict k\nb \\zzz c\nd", "SELECT a b d", true},
		{"a \\startpipeline", "a", true},
		{"a \\i -\nb", "a b", true},
		{"a \\set x y\nb", "a b", true},
		{"a \\connect\nb\nc", "a b c", true},
		{"a \\prompt x \\\\ b 'c'\nd\ne", "a b d e", true},
		// The rest of the line and the text after the answer are one string.
		{"a \\prompt x \\\\ 'b\n' c '\n' d", "a c d", false},
		{`a \prompt x \\ 'b`, "a", true},
		// The server reads a string over two lines as one, psql as two.
		{"SELECT E'a'\n'\\' b '", "SELECT b", true},
		{"SELECT E'a' -- x\n'\\'' b '", "SELECT b", true},
		{"SELECT E'a'\r'\\' b '", "", true},
		{"SELECT 'a'\n'\\'", "", true},
		// psql ends a statement at the end of each line, or asks about it.
		{"\\set SINGLELINE on", "", false},
		{"\\set 'SINGLE'LINE on", "", false},
		{`\set "SINGLE"'STEP' on`, "", false},
		{"\\prompt SINGLELINE\non", "on", false},
		{"\\getenv SINGLELINE X", "", false},
		{"\\echo SINGLELINE", "", true},
	} {
		_, words, ok := PsqlStatements(tc.sql)
		var got []string
		for i, isWord := range words {
			if isWord {
				got = append(got, tc.sql[i:i+len(tc.sql[i:])-len(strings.TrimLeft(tc.sql[i:], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"))])
			}
		}
		if ok != tc.ok || strings.Join(got, " ") != tc.words {
			t.Errorf("PsqlStatements(%q): words %q, %t, want %q, %t", tc.sql, got, ok, tc.words, tc.ok)
		}
	}
}

func TestPsqlStatementsOfLargeTexts(t *testing.T) {
	row := `INSERT INTO posts VALUES (1, 'It\'s a day\r\nin (May)\n &nbsp;\"C:\\dir\\file\" and more', 'x');` + "\n"
	var branches strings.Builder
	for i := range 40 {
		fmt.Fprintf(&branches, "\\if x\n+ %d\n\\endif\n", i)
	}
	for name, tc := range map[string]struct {
		sql string
		ok  bool
	}{
		"rows of a MySQL dump":      {strings.Repeat(row, 20_000), true},
		"one row of a MySQL dump":   {strings.Repeat(strings.TrimSpace(row), 20_000), true},
		"MySQL updates":             {strings.Repeat(`UPDATE posts SET a = 'It\'s\r\nnew\n' WHERE id = 1;`+"\n", 400), true},
		"commands":                  {strings.Repeat("SELECT 1 \\x\n\\g\n", 50_000), true},
		"commands in one line":      {strings.Repeat(`SELECT 1 \x \g \\ `, 50_000), true},
		"unclosed comments":         {strings.Repeat("SELECT 1 \\x \\\\ /*\n", 20_000), false},
		"statement that never ends": {strings.Repeat("a \\x \\\\ b \\y\n", 1000), false},
		"equal branches":            {strings.Repeat("\\if x\n+ 1\n\\endif\n", 400), true},
		"copies":                    {strings.Repeat("COPY t FROM STDIN;\n1\n\\.\n", 1000), true},
		"mode":                      {"\\set SINGLELINE\nSELECT 1", false},
		"branches":                  {branches.String(), false},
	} {
		start := time.Now()
		if _, _, ok := PsqlStatements(tc.sql); ok != tc.ok {
			t.Errorf("%s: ok = %t, want %t", name, ok, tc.ok)
		}
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s: %d bytes took %s", name, len(tc.sql), took)
		}
		t.Logf("%s: %d bytes, %s", name, len(tc.sql), time.Since(start))
	}
}

func TestSplitSQLiteLines(t *testing.T) {
	for sql, want := range map[string][]string{
		"": nil,
		"SELECT 1\n/\nSELECT 2 / 3\nGO -- c\n / /* c */\nSELECT 4": {"SELECT 1", "SELECT 2 / 3", "SELECT 4"},
		"SELECT 1\ngo 5\nSELECT 2\n/ 2\n":                          nil,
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
			if tok.Kind == TokCommand {
				tok.Val = "<command>"
			}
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
