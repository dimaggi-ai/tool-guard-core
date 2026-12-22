// Package mssql provides a token-preserving Classifier for Microsoft
// SQL Server / Azure SQL T-SQL strings.
//
// It lexes T-SQL using pkg/sqlguard/internal/lexer (handling -- and
// nested /* */ comments, '...' strings with ” escapes, [...] identifiers
// with ]] escapes, and ANSI "..." identifiers with "" escapes), splits
// statements on semicolons, on standalone GO batch separators and where one
// follows another without a semicolon, resolves WITH ... CTE clauses
// fail-closed, extracts referenced tables and function calls (preserving quoted
// identifiers), and flags MSSQL dynamic-SQL / shell / file / linked-server
// primitives.
package mssql

import (
	"fmt"
	"strings"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

const Dialect = "mssql"

func init() {
	sqlguard.Register(&classifier{})
}

type classifier struct{}

func (classifier) Dialect() string { return Dialect }

func (c classifier) Classify(in string) (sqlguard.Classification, error) {
	if strings.TrimSpace(in) == "" {
		return sqlguard.Classification{}, fmt.Errorf("mssql parse: empty input")
	}
	tokens, err := lexer.Lex(in, lexer.MSSQLOptions)
	if err != nil {
		return sqlguard.Classification{}, fmt.Errorf("mssql parse: %w", err)
	}
	var stmts [][]lexer.Token
	for _, part := range lexer.SplitStatements(tokens, true) {
		if !balanced(part) {
			return sqlguard.Classification{}, fmt.Errorf("mssql parse: unbalanced parentheses")
		}
		stmts = append(stmts, splitBatch(part)...)
	}
	if len(stmts) == 0 {
		return sqlguard.Classification{}, fmt.Errorf("mssql parse: no statements")
	}

	cl := sqlguard.Classification{Dialect: Dialect, StmtCount: len(stmts)}

	for _, stmt := range stmts {
		query := stmt
		for len(query) > 1 && query[0].Kind == lexer.TokLParen { // (SELECT ...)
			query = query[1:]
		}
		first := lexer.FirstKeyword(query)
		// Resolve WITH ... AS (...) <main_stmt>; fail closed if malformed.
		if first == "WITH" {
			past, ok := lexer.KeywordPastWith(stmt)
			if !ok {
				return sqlguard.Classification{}, fmt.Errorf("mssql parse: malformed WITH clause")
			}
			first = past
		}
		kind := keywordToKind(first)
		// SELECT ... INTO newtable creates a new table in T-SQL. INTO is a
		// reserved word, so it has no other use in a query, at any depth.
		if kind == sqlguard.KindSelect && lexer.ContainsKeyword(stmt, "INTO") {
			kind = sqlguard.KindCreate
		}
		if kind == sqlguard.KindOther && callsProcedure(stmt) {
			kind = sqlguard.KindExecute
		}
		cl.TopLevelKinds = append(cl.TopLevelKinds, kind)

		// Dynamic SQL: EXEC / EXECUTE, sp_executesql, sp_configure, RECONFIGURE.
		if kind == sqlguard.KindExecute || kind == sqlguard.KindCall {
			cl.UsesDynamicSQL = true
		}
		if lexer.ContainsIdentCI(stmt, "sp_executesql", "sp_configure", "reconfigure") {
			cl.UsesDynamicSQL = true
		}

		// Shell exec, OLE automation, and file / remote-data primitives.
		// Checked via token identifiers so bracket/quote-wrapped names like
		// [xp_cmdshell] or "openrowset" are caught as well.
		if lexer.ContainsIdentCI(stmt,
			"xp_cmdshell",
			"sp_oacreate",
			"sp_oamethod",
			"sp_oadestroy",
			"sp_oageterrorinfo",
			"openrowset",
			"opendatasource",
			"openquery",
			"openxml",
			"openjson",
			"sp_xml_preparedocument",
		) {
			cl.UsesProgram = true
		}
		if lexer.ContainsKeywordSeq(stmt, "BULK", "INSERT") {
			cl.UsesProgram = true
		}

		// WAITFOR DELAY / TIME — time-based DoS / blind-injection oracle.
		if lexer.ContainsKeywordSeq(stmt, "WAITFOR", "DELAY") ||
			lexer.ContainsKeywordSeq(stmt, "WAITFOR", "TIME") {
			cl.UsesDynamicSQL = true
		}

		// Cursor declarations carry SQL bodies — treat as dynamic.
		if first == "DECLARE" && lexer.ContainsKeyword(stmt, "CURSOR") {
			cl.UsesDynamicSQL = true
		}

		// Linked-server / cross-server 4-part names:
		// server.db.schema.table or [server].[db].[schema].[table].
		if lexer.HasFourPartName(stmt) {
			cl.UsesProgram = true
		}

		// Modifying CTE detection:
		//   WITH d AS (DELETE FROM users OUTPUT deleted.*) SELECT * FROM d
		if kind == sqlguard.KindSelect && lexer.HasModifyingCTE(stmt) {
			cl.MutatesViaCTE = true
		}

		// CREATE and ALTER of a procedure, trigger or function carry an arbitrary body.
		switch (&statement{tokens: stmt}).module() {
		case "PROCEDURE", "TRIGGER", "FUNCTION":
			cl.UsesDynamicSQL = true
		}
	}

	cl.Functions, cl.FunctionsQualified = lexer.CollectFunctions(stmts)
	cl.Tables = lexer.CollectTables(stmts, lexer.MSSQLTables)
	cl.ReadOnly = cl.IsPureSelect() && !cl.UsesDynamicSQL && !cl.UsesProgram && !cl.MutatesViaCTE
	return cl, nil
}

func keywordToKind(kw string) sqlguard.Kind {
	switch strings.ToUpper(kw) {
	case "SELECT":
		return sqlguard.KindSelect
	case "INSERT":
		return sqlguard.KindInsert
	case "UPDATE":
		return sqlguard.KindUpdate
	case "DELETE":
		return sqlguard.KindDelete
	case "MERGE":
		// MERGE has INSERT/UPDATE/DELETE branches — treat as UPDATE
		// for policy purposes (it's a write).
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
	case "DENY":
		// MSSQL has a DENY statement (similar to REVOKE)
		return sqlguard.KindRevoke
	case "EXEC", "EXECUTE":
		return sqlguard.KindExecute
	case "BEGIN", "COMMIT", "ROLLBACK", "SAVE":
		return sqlguard.KindTransaction
	case "SET", "DECLARE":
		return sqlguard.KindSet
	case "USE":
		return sqlguard.KindSet
	case "BACKUP", "RESTORE", "DBCC", "BULK", "WAITFOR":
		return sqlguard.KindOther
	case "PRINT", "RAISERROR", "THROW":
		return sqlguard.KindOther
	case "IF", "WHILE":
		return sqlguard.KindOther
	}
	return sqlguard.KindOther
}
