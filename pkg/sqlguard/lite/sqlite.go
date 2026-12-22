package lite

import (
	"fmt"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

const dialectSQLite = "sqlite"

func init() {
	sqlguard.Register(&sqliteClassifier{})
}

type sqliteClassifier struct{}

func (sqliteClassifier) Dialect() string { return dialectSQLite }

func (c sqliteClassifier) Classify(in string) (sqlguard.Classification, error) {
	if strings.TrimSpace(in) == "" {
		return sqlguard.Classification{}, fmt.Errorf("sqlite parse: empty input")
	}
	tokens, err := lexer.Lex(in, lexer.SQLiteOptions)
	if err != nil {
		return sqlguard.Classification{}, fmt.Errorf("sqlite parse: %w", mapLexerErr(err))
	}
	stmts := lexer.SplitStatements(tokens, false)
	if len(stmts) == 0 {
		return sqlguard.Classification{}, fmt.Errorf("sqlite parse: no statements")
	}
	cl := sqlguard.Classification{Dialect: dialectSQLite, StmtCount: len(stmts)}

	for _, stmt := range stmts {
		first := lexer.FirstKeyword(stmt)
		// Resolve WITH ... AS (...) <main_stmt>; fail closed if malformed.
		if first == "WITH" {
			past, ok := lexer.KeywordPastWith(stmt)
			if !ok {
				return sqlguard.Classification{}, fmt.Errorf("sqlite parse: malformed WITH clause")
			}
			first = past
		}
		kind := sqliteKeywordToKind(first)
		cl.TopLevelKinds = append(cl.TopLevelKinds, kind)

		// ATTACH DATABASE 'path' is the SQLite file-read primitive.
		if first == "ATTACH" {
			cl.UsesProgram = true
		}

		// Triggers carry a body of arbitrary SQL.
		if first == "CREATE" && (lexer.ContainsKeywordSeq(stmt, "CREATE", "TRIGGER") ||
			lexer.ContainsKeywordSeq(stmt, "CREATE", "TEMP", "TRIGGER") ||
			lexer.ContainsKeywordSeq(stmt, "CREATE", "TEMPORARY", "TRIGGER")) {
			cl.UsesDynamicSQL = true
		}

		if kind == sqlguard.KindSelect && lexer.HasModifyingCTE(stmt) {
			cl.MutatesViaCTE = true
		}
	}

	cl.Functions, cl.FunctionsQualified = lexer.CollectFunctions(stmts)
	cl.Tables = lexer.CollectTables(stmts, lexer.SQLiteTables)

	cl.ReadOnly = cl.IsPureSelect() && !cl.UsesDynamicSQL && !cl.UsesProgram && !cl.MutatesViaCTE
	return cl, nil
}

func sqliteKeywordToKind(kw string) sqlguard.Kind {
	switch kw {
	case "SELECT", "TABLE", "VALUES":
		return sqlguard.KindSelect
	case "INSERT", "REPLACE":
		return sqlguard.KindInsert
	case "UPDATE":
		return sqlguard.KindUpdate
	case "DELETE":
		return sqlguard.KindDelete
	case "CREATE":
		return sqlguard.KindCreate
	case "DROP":
		return sqlguard.KindDrop
	case "ALTER":
		return sqlguard.KindAlter
	case "PRAGMA":
		return sqlguard.KindSet
	case "ATTACH", "DETACH":
		return sqlguard.KindOther
	case "BEGIN", "COMMIT", "ROLLBACK", "END", "SAVEPOINT", "RELEASE":
		return sqlguard.KindTransaction
	case "VACUUM", "ANALYZE", "REINDEX":
		return sqlguard.KindOther
	case "EXPLAIN":
		return sqlguard.KindOther
	}
	return sqlguard.KindOther
}
