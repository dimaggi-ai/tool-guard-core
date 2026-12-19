package mssql

import "github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"

func isMSSQLCreateRoutine(stmt []lexer.Token) bool {
	return lexer.ContainsKeywordSeq(stmt, "CREATE", "PROCEDURE") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "ALTER", "PROCEDURE") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "PROC") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "ALTER", "PROC") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "TRIGGER") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "ALTER", "TRIGGER") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "FUNCTION") ||
		lexer.ContainsKeywordSeq(stmt, "CREATE", "OR", "ALTER", "FUNCTION")
}
