package lite

import (
	"fmt"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

const dialectMySQL = "mysql"

func init() {
	sqlguard.Register(&mysqlClassifier{})
}

type mysqlClassifier struct{}

func (mysqlClassifier) Dialect() string { return dialectMySQL }

func (m mysqlClassifier) Classify(in string) (sqlguard.Classification, error) {
	if strings.TrimSpace(in) == "" {
		return sqlguard.Classification{}, fmt.Errorf("mysql parse: empty input")
	}
	tokens, err := lexer.Lex(in, lexer.MySQLOptions)
	if err != nil {
		return sqlguard.Classification{}, fmt.Errorf("mysql parse: %w", mapLexerErr(err))
	}
	cl, err := classifyMySQLTokens(tokens)
	if err != nil {
		return sqlguard.Classification{}, err
	}

	// Defense-in-depth for MySQL ANSI_QUOTES parser differential:
	// when the input contains `\"` and default-mode MySQL sees a benign
	// pure SELECT, also check under ANSI_QUOTES ("..." without backslash
	// escapes) so `SELECT "a\"; DELETE FROM users -- "` cannot bypass
	// servers running with ANSI_QUOTES enabled.
	if strings.Contains(in, `\"`) && cl.ReadOnly {
		if ansiTokens, ansiErr := lexer.Lex(in, lexer.MySQLANSIOptions); ansiErr == nil {
			if ansiCl, ansiClsErr := classifyMySQLTokens(ansiTokens); ansiClsErr != nil {
				return sqlguard.Classification{}, ansiClsErr
			} else if !ansiCl.ReadOnly {
				return ansiCl, nil
			}
		}
	}

	return cl, nil
}

func classifyMySQLTokens(tokens []lexer.Token) (sqlguard.Classification, error) {
	stmts := lexer.SplitStatements(tokens, false)
	if len(stmts) == 0 {
		return sqlguard.Classification{}, fmt.Errorf("mysql parse: no statements")
	}
	cl := sqlguard.Classification{Dialect: dialectMySQL, StmtCount: len(stmts)}

	for _, stmt := range stmts {
		first := lexer.FirstKeyword(stmt)
		// Resolve WITH ... AS (...) <main_stmt>; fail closed if malformed.
		if first == "WITH" {
			past, ok := lexer.KeywordPastWith(stmt)
			if !ok {
				return sqlguard.Classification{}, fmt.Errorf("mysql parse: malformed WITH clause")
			}
			first = past
		}
		kind := mysqlKeywordToKind(first)
		cl.TopLevelKinds = append(cl.TopLevelKinds, kind)

		switch kind {
		case sqlguard.KindCall, sqlguard.KindExecute, sqlguard.KindPrepare, sqlguard.KindDo:
			cl.UsesDynamicSQL = true
		}

		// CREATE FUNCTION / PROCEDURE / TRIGGER / EVENT bodies hold arbitrary SQL.
		if kind == sqlguard.KindCreate && isMySQLCreateRoutine(stmt) {
			cl.UsesDynamicSQL = true
		}

		// LOAD DATA INFILE / LOAD XML is MySQL's moral equivalent of COPY FROM PROGRAM.
		if kind == sqlguard.KindLoad {
			cl.UsesProgram = true
		}

		// SELECT ... INTO OUTFILE / INTO DUMPFILE writes server-side files.
		if kind == sqlguard.KindSelect && (lexer.ContainsKeywordSeq(stmt, "INTO", "OUTFILE") ||
			lexer.ContainsKeywordSeq(stmt, "INTO", "DUMPFILE")) {
			cl.UsesProgram = true
		}

		// Modifying CTE check.
		if kind == sqlguard.KindSelect && lexer.HasModifyingCTE(stmt) {
			cl.MutatesViaCTE = true
		}
	}

	cl.Functions, cl.FunctionsQualified = lexer.CollectFunctions(tokens)
	for _, fn := range cl.Functions {
		if fn == "load_file" {
			cl.UsesProgram = true
			break
		}
	}
	cl.Tables = lexer.CollectTables(tokens)

	cl.ReadOnly = cl.IsPureSelect() && !cl.UsesDynamicSQL && !cl.UsesProgram && !cl.MutatesViaCTE
	return cl, nil
}

func isMySQLCreateRoutine(stmt []lexer.Token) bool {
	// Skip ordinary DDL objects right after CREATE [OR REPLACE] [TEMPORARY].
	i := 1
	if i+1 < len(stmt) && stmt[i].IsKeyword("OR") && stmt[i+1].IsKeyword("REPLACE") {
		i += 2
	}
	if i < len(stmt) && stmt[i].IsKeyword("TEMPORARY") {
		i++
	}
	if i < len(stmt) {
		switch {
		case stmt[i].IsKeyword("TABLE"),
			stmt[i].IsKeyword("INDEX"),
			stmt[i].IsKeyword("UNIQUE"),
			stmt[i].IsKeyword("FULLTEXT"),
			stmt[i].IsKeyword("SPATIAL"),
			stmt[i].IsKeyword("DATABASE"),
			stmt[i].IsKeyword("SCHEMA"),
			stmt[i].IsKeyword("USER"),
			stmt[i].IsKeyword("ROLE"),
			stmt[i].IsKeyword("VIEW"):
			return false
		}
	}
	// Handles CREATE [DEFINER=...] [AGGREGATE] FUNCTION|PROCEDURE|TRIGGER|EVENT.
	return lexer.ContainsKeyword(stmt, "FUNCTION") ||
		lexer.ContainsKeyword(stmt, "PROCEDURE") ||
		lexer.ContainsKeyword(stmt, "TRIGGER") ||
		lexer.ContainsKeyword(stmt, "EVENT")
}

func mysqlKeywordToKind(kw string) sqlguard.Kind {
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
	case "TRUNCATE":
		return sqlguard.KindTruncate
	case "ALTER", "RENAME":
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
	case "PREPARE", "DEALLOCATE":
		return sqlguard.KindPrepare
	case "LOAD":
		return sqlguard.KindLoad
	case "SET", "DECLARE":
		return sqlguard.KindSet
	case "BEGIN", "COMMIT", "ROLLBACK", "START", "SAVEPOINT", "RELEASE":
		return sqlguard.KindTransaction
	case "EXPLAIN", "DESCRIBE", "DESC":
		return sqlguard.KindOther
	case "ANALYZE", "OPTIMIZE", "REPAIR", "CHECK", "FLUSH", "RESET":
		return sqlguard.KindOther
	case "SHOW", "USE":
		return sqlguard.KindOther
	case "LOCK", "UNLOCK":
		return sqlguard.KindOther
	}
	return sqlguard.KindOther
}
