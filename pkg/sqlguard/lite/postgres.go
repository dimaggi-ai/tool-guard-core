package lite

import (
	"fmt"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

const dialectPostgres = "postgres"

func init() {
	sqlguard.Register(&pgClassifier{})
}

type pgClassifier struct{}

func (pgClassifier) Dialect() string { return dialectPostgres }

func (p pgClassifier) Classify(in string) (sqlguard.Classification, error) {
	if strings.TrimSpace(in) == "" {
		return sqlguard.Classification{}, fmt.Errorf("postgres parse: empty input")
	}
	tokens, err := lexer.Lex(in, lexer.PostgresOptions)
	if err != nil {
		return sqlguard.Classification{}, fmt.Errorf("postgres parse: %w", mapLexerErr(err))
	}
	stmts := lexer.SplitStatements(tokens, false)
	if len(stmts) == 0 {
		return sqlguard.Classification{}, fmt.Errorf("postgres parse: no statements")
	}
	cl := sqlguard.Classification{Dialect: dialectPostgres, StmtCount: len(stmts)}

	for _, stmt := range stmts {
		first := lexer.FirstKeyword(stmt)
		// WITH ... AS (...) <DML> — the post-CTE keyword is the REAL
		// top-level statement. If the WITH clause is malformed or
		// cannot be resolved to a trailing statement keyword, fail
		// closed with a parse error rather than falling back to SELECT.
		if first == "WITH" {
			past, ok := lexer.KeywordPastWith(stmt)
			if !ok {
				return sqlguard.Classification{}, fmt.Errorf("postgres parse: malformed WITH clause")
			}
			first = past
		}
		kind := pgKeywordToKind(first)
		// SELECT ... INTO newtable creates a table in Postgres (equivalent
		// to CREATE TABLE AS) — it is a mutation, not a read-only SELECT.
		if kind == sqlguard.KindSelect && lexer.HasTopLevelKeyword(stmt, "INTO") {
			kind = sqlguard.KindCreate
		}
		cl.TopLevelKinds = append(cl.TopLevelKinds, kind)

		switch kind {
		case sqlguard.KindDo, sqlguard.KindExecute, sqlguard.KindPrepare, sqlguard.KindCall:
			cl.UsesDynamicSQL = true
		}

		// CREATE FUNCTION / PROCEDURE / TRIGGER bodies hold arbitrary SQL.
		if kind == sqlguard.KindCreate && isPGCreateRoutine(stmt) {
			cl.UsesDynamicSQL = true
		}

		// COPY ... FROM/TO PROGRAM is the shell-via-DB primitive.
		if kind == sqlguard.KindCopy && (lexer.ContainsKeywordSeq(stmt, "FROM", "PROGRAM") ||
			lexer.ContainsKeywordSeq(stmt, "TO", "PROGRAM")) {
			cl.UsesProgram = true
		}

		// Modifying CTE detection.
		if kind == sqlguard.KindSelect && lexer.HasModifyingCTE(stmt) {
			cl.MutatesViaCTE = true
		}
	}

	cl.Functions, cl.FunctionsQualified = lexer.CollectFunctions(stmts)
	cl.Tables = lexer.CollectTables(stmts, lexer.PostgresTables)

	cl.ReadOnly = cl.IsPureSelect() && !cl.UsesDynamicSQL && !cl.UsesProgram && !cl.MutatesViaCTE
	return cl, nil
}

func isPGCreateRoutine(stmt []lexer.Token) bool {
	return lexer.ContainsKeywordSeq(stmt, "CREATE", "FUNCTION") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "REPLACE", "FUNCTION") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "PROCEDURE") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "REPLACE", "PROCEDURE") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "TRIGGER") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "REPLACE", "TRIGGER") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "CONSTRAINT", "TRIGGER") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "REPLACE", "CONSTRAINT", "TRIGGER")
}

func pgKeywordToKind(kw string) sqlguard.Kind {
	switch kw {
	case "SELECT", "TABLE", "VALUES":
		return sqlguard.KindSelect
	case "INSERT":
		return sqlguard.KindInsert
	case "UPDATE":
		return sqlguard.KindUpdate
	case "DELETE":
		return sqlguard.KindDelete
	case "MERGE":
		return sqlguard.KindUpdate
	case "CREATE":
		return sqlguard.KindCreate
	case "DROP":
		return sqlguard.KindDrop
	case "TRUNCATE":
		return sqlguard.KindTruncate
	case "ALTER":
		return sqlguard.KindAlter
	case "GRANT":
		return sqlguard.KindGrant
	case "REVOKE":
		return sqlguard.KindRevoke
	case "DO":
		return sqlguard.KindDo
	case "CALL":
		return sqlguard.KindCall
	case "EXECUTE":
		return sqlguard.KindExecute
	case "PREPARE":
		return sqlguard.KindPrepare
	case "COPY":
		return sqlguard.KindCopy
	case "LOAD":
		return sqlguard.KindLoad
	case "SET":
		return sqlguard.KindSet
	case "DISCARD":
		return sqlguard.KindDiscard
	case "BEGIN", "COMMIT", "ROLLBACK", "START", "END", "ABORT", "SAVE", "RELEASE":
		return sqlguard.KindTransaction
	case "EXPLAIN":
		return sqlguard.KindOther
	case "VACUUM", "ANALYZE", "CLUSTER", "REINDEX", "LOCK", "CHECKPOINT", "REFRESH":
		return sqlguard.KindOther
	case "NOTIFY", "LISTEN", "UNLISTEN":
		return sqlguard.KindOther
	case "SHOW", "RESET":
		return sqlguard.KindOther
	}
	return sqlguard.KindOther
}
