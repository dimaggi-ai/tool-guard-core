//go:build pg_strict

// Package postgres provides a Classifier for PostgreSQL SQL strings
// by wrapping pganalyze/pg_query_go (cgo binding to libpg_query, the
// real Postgres grammar carved out of the server source).
package postgres

import (
	"fmt"
	"sort"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v5"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

const Dialect = "postgres"

func init() {
	sqlguard.Register(&classifier{})
}

type classifier struct{}

func (classifier) Dialect() string { return Dialect }

type tableRef struct {
	name      string
	qualified bool
}

func (c classifier) Classify(sql string) (sqlguard.Classification, error) {
	res, err := pg_query.Parse(sql)
	if err != nil {
		return sqlguard.Classification{}, fmt.Errorf("postgres parse: %w", err)
	}
	cl := sqlguard.Classification{Dialect: Dialect, StmtCount: len(res.Stmts)}

	funcSet := map[string]struct{}{}
	qualSet := map[string]struct{}{}
	tableSet := map[string]struct{}{}
	addFunc := func(qualified, last string) {
		if last != "" {
			funcSet[last] = struct{}{}
		}
		if qualified != "" {
			qualSet[qualified] = struct{}{}
		}
	}

	for _, raw := range res.Stmts {
		if raw == nil || raw.Stmt == nil {
			continue
		}
		kind := topLevelKind(raw.Stmt)

		// Dynamic-SQL flag — set by ANY top-level form that constructs
		// or runs SQL at runtime. Anonymous DO blocks, EXECUTE, PREPARE,
		// CREATE FUNCTION with a body, plus the procedural CALL form.
		switch kind {
		case sqlguard.KindDo, sqlguard.KindExecute, sqlguard.KindPrepare, sqlguard.KindCall:
			cl.UsesDynamicSQL = true
		}
		if kind == sqlguard.KindCreate {
			// CREATE FUNCTION / PROCEDURE / TRIGGER introduces a body that can run
			// arbitrary SQL at later invocation time. Treat as dynamic.
			if isCreateRoutine(raw.Stmt) {
				cl.UsesDynamicSQL = true
			}
		}

		// Postgres' COPY ... FROM/TO PROGRAM is the moral equivalent of
		// shell access via the database engine.
		if kind == sqlguard.KindCopy {
			if isCopyProgram(raw.Stmt) {
				cl.UsesProgram = true
			}
		}

		// Walk every protobuf message in the statement tree to collect:
		//  - FuncCall nodes (all function invocations)
		//  - RangeVar nodes (including direct fields like InsertStmt.Relation,
		//    UpdateStmt.Relation, DeleteStmt.Relation, IntoClause.Rel)
		//  - DropStmt table targets
		//  - CommonTableExpr names (excluded when referenced unqualified)
		//  - SelectStmt.IntoClause (SELECT ... INTO newtable creates a table)
		//  - Nested DML inside a top-level SELECT (modifying CTEs)
		isReadTop := kind == sqlguard.KindSelect
		var seenMutating bool
		var seenSelectInto bool
		cteNames := map[string]struct{}{}
		var stmtTables []tableRef

		walkMessages(raw.Stmt, func(msg any) {
			switch m := msg.(type) {
			case *pg_query.FuncCall:
				if m != nil {
					qualified, last := funcName(m)
					addFunc(qualified, last)
				}
			case *pg_query.CommonTableExpr:
				if m != nil && m.Ctename != "" {
					cteNames[strings.ToLower(m.Ctename)] = struct{}{}
				}
			case *pg_query.RangeVar:
				if name, qualified := rangeVarName(m); name != "" {
					stmtTables = append(stmtTables, tableRef{name: name, qualified: qualified})
				}
			case *pg_query.DropStmt:
				if m != nil && isTableObjectType(m.RemoveType) {
					for _, obj := range m.Objects {
						if name, qualified := objectNameList(obj); name != "" {
							stmtTables = append(stmtTables, tableRef{name: name, qualified: qualified})
						}
					}
				}
			case *pg_query.SelectStmt:
				if m != nil && m.IntoClause != nil {
					seenSelectInto = true
				}
			case *pg_query.InsertStmt,
				*pg_query.UpdateStmt,
				*pg_query.DeleteStmt,
				*pg_query.MergeStmt:
				if isReadTop {
					seenMutating = true
				}
			}
		})

		// SELECT ... INTO newtable creates a new table in Postgres (equivalent
		// to CREATE TABLE AS) — classify as KindCreate so it is never treated
		// as a read-only SELECT.
		if kind == sqlguard.KindSelect && seenSelectInto {
			kind = sqlguard.KindCreate
		}
		cl.TopLevelKinds = append(cl.TopLevelKinds, kind)

		if seenMutating {
			cl.MutatesViaCTE = true
		}
		for _, tr := range stmtTables {
			if !tr.qualified {
				if _, isCTE := cteNames[tr.name]; isCTE {
					continue
				}
			}
			tableSet[tr.name] = struct{}{}
		}
	}

	cl.Functions = sortedKeys(funcSet)
	cl.FunctionsQualified = sortedKeys(qualSet)
	cl.Tables = sortedKeys(tableSet)

	// ReadOnly is derived for PG (the native parser doesn't expose it).
	cl.ReadOnly = derivedReadOnly(&cl)

	return cl, nil
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// derivedReadOnly: a Postgres statement is treated as read-only when it
// is a single SELECT and is not flagged as dynamic-SQL, program-exec, or
// modifying-CTE.
func derivedReadOnly(c *sqlguard.Classification) bool {
	if !c.IsPureSelect() {
		return false
	}
	if c.UsesDynamicSQL || c.UsesProgram || c.MutatesViaCTE {
		return false
	}
	return true
}

func topLevelKind(node *pg_query.Node) sqlguard.Kind {
	if node == nil || node.Node == nil {
		return sqlguard.KindUnknown
	}
	switch n := node.Node.(type) {
	case *pg_query.Node_SelectStmt:
		if n.SelectStmt != nil && n.SelectStmt.IntoClause != nil {
			return sqlguard.KindCreate
		}
		return sqlguard.KindSelect
	case *pg_query.Node_InsertStmt:
		return sqlguard.KindInsert
	case *pg_query.Node_UpdateStmt:
		return sqlguard.KindUpdate
	case *pg_query.Node_DeleteStmt:
		return sqlguard.KindDelete
	case *pg_query.Node_MergeStmt:
		return sqlguard.KindUpdate
	case *pg_query.Node_CreateStmt,
		*pg_query.Node_CreateTableAsStmt,
		*pg_query.Node_CreateFunctionStmt,
		*pg_query.Node_CreateRoleStmt,
		*pg_query.Node_CreateSchemaStmt,
		*pg_query.Node_CreateExtensionStmt,
		*pg_query.Node_CreateTrigStmt,
		*pg_query.Node_ViewStmt,
		*pg_query.Node_IndexStmt:
		return sqlguard.KindCreate
	case *pg_query.Node_DropStmt:
		return sqlguard.KindDrop
	case *pg_query.Node_TruncateStmt:
		return sqlguard.KindTruncate
	case *pg_query.Node_AlterTableStmt,
		*pg_query.Node_AlterRoleStmt,
		*pg_query.Node_AlterFunctionStmt:
		return sqlguard.KindAlter
	case *pg_query.Node_GrantStmt:
		if n.GrantStmt != nil && !n.GrantStmt.IsGrant {
			return sqlguard.KindRevoke
		}
		return sqlguard.KindGrant
	case *pg_query.Node_GrantRoleStmt:
		if n.GrantRoleStmt != nil && !n.GrantRoleStmt.IsGrant {
			return sqlguard.KindRevoke
		}
		return sqlguard.KindGrant
	case *pg_query.Node_DoStmt:
		return sqlguard.KindDo
	case *pg_query.Node_CallStmt:
		return sqlguard.KindCall
	case *pg_query.Node_ExecuteStmt:
		return sqlguard.KindExecute
	case *pg_query.Node_PrepareStmt:
		return sqlguard.KindPrepare
	case *pg_query.Node_CopyStmt:
		return sqlguard.KindCopy
	case *pg_query.Node_LoadStmt:
		return sqlguard.KindLoad
	case *pg_query.Node_VariableSetStmt:
		return sqlguard.KindSet
	case *pg_query.Node_DiscardStmt:
		return sqlguard.KindDiscard
	case *pg_query.Node_TransactionStmt:
		return sqlguard.KindTransaction
	}
	return sqlguard.KindOther
}

func isCreateRoutine(node *pg_query.Node) bool {
	if node == nil {
		return false
	}
	switch node.Node.(type) {
	case *pg_query.Node_CreateFunctionStmt, *pg_query.Node_CreateTrigStmt:
		return true
	}
	return false
}

func isCopyProgram(node *pg_query.Node) bool {
	if node == nil {
		return false
	}
	if cs, ok := node.Node.(*pg_query.Node_CopyStmt); ok && cs.CopyStmt != nil {
		return cs.CopyStmt.IsProgram
	}
	return false
}

func rangeVarName(rv *pg_query.RangeVar) (name string, qualified bool) {
	if rv == nil || rv.Relname == "" {
		return "", false
	}
	rel := strings.ToLower(rv.Relname)
	if rv.Catalogname != "" && rv.Schemaname != "" {
		return strings.ToLower(rv.Catalogname) + "." + strings.ToLower(rv.Schemaname) + "." + rel, true
	}
	if rv.Schemaname != "" {
		return strings.ToLower(rv.Schemaname) + "." + rel, true
	}
	return rel, false
}

func isTableObjectType(ot pg_query.ObjectType) bool {
	switch ot {
	case pg_query.ObjectType_OBJECT_TABLE,
		pg_query.ObjectType_OBJECT_VIEW,
		pg_query.ObjectType_OBJECT_MATVIEW,
		pg_query.ObjectType_OBJECT_FOREIGN_TABLE:
		return true
	}
	return false
}

func objectNameList(n *pg_query.Node) (name string, qualified bool) {
	if n == nil {
		return "", false
	}
	lst := n.GetList()
	if lst == nil || len(lst.Items) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(lst.Items))
	for _, item := range lst.Items {
		if s := item.GetString_(); s != nil && s.Sval != "" {
			parts = append(parts, strings.ToLower(s.Sval))
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "."), len(parts) > 1
}

// funcName extracts the qualified and unqualified name from a FuncCall
// node. Postgres function names are a list of String nodes; we join
// them with dots for the qualified form and take the last element as
// the unqualified name.
func funcName(fc *pg_query.FuncCall) (qualified, last string) {
	if fc == nil {
		return "", ""
	}
	parts := make([]string, 0, len(fc.Funcname))
	for _, n := range fc.Funcname {
		if n == nil {
			continue
		}
		if s := n.GetString_(); s != nil && s.Sval != "" {
			parts = append(parts, strings.ToLower(s.Sval))
		}
	}
	if len(parts) == 0 {
		return "", ""
	}
	if len(parts) == 1 {
		return parts[0], parts[0]
	}
	return strings.Join(parts, "."), parts[len(parts)-1]
}
