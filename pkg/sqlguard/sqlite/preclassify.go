//go:build sqlite_strict

package sqlite

import (
	"fmt"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

// preClassify is a tiny first-keyword check for SQLite statements that
// rqlite/sql refuses to parse but which we still need to surface so
// policies can route them. Returns (Classification, true, nil) when it
// recognises the input; (zero, false, nil) otherwise → caller falls through
// to the real parser.
//
// Statements handled:
//
//	VACUUM         → KindOther                (maintenance; could be DoS)
//	ATTACH DB '…'  → KindOther + UsesProgram  (file read primitive)
//	DETACH DB …    → KindOther                (DB management)
//
// Such a statement must be the only one in the input. Next to another
// statement it is an error, because the parser cannot read that input.
func preClassify(in string) (sqlguard.Classification, bool, error) {
	tokens, err := lexer.Lex(in, lexer.SQLiteOptions)
	if err != nil {
		return sqlguard.Classification{}, false, fmt.Errorf("sqlite parse: %w", err)
	}
	stmts := lexer.SplitStatements(tokens, false)
	for _, stmt := range stmts {
		first := lexer.FirstKeyword(stmt)
		switch first {
		case "VACUUM", "ATTACH", "DETACH":
		default:
			continue
		}
		if len(stmts) > 1 {
			return sqlguard.Classification{}, false,
				fmt.Errorf("sqlite parse: %s together with another statement is not supported", first)
		}
		return sqlguard.Classification{
			Dialect:       Dialect,
			StmtCount:     1,
			TopLevelKinds: []sqlguard.Kind{sqlguard.KindOther},
			// ATTACH DATABASE 'path' AS name — file read primitive.
			// Treat as a "program/file-touching" statement so policies
			// with no_program_exec deny it.
			UsesProgram: first == "ATTACH",
		}, true, nil
	}
	return sqlguard.Classification{}, false, nil
}
