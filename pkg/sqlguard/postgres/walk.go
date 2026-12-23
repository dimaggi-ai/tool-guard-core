//go:build pg_strict

package postgres

import (
	pg_query "github.com/pganalyze/pg_query_go/v5"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// treeWalker visits every protobuf message of a statement: the *pg_query.Node
// wrappers and direct fields such as InsertStmt.Relation. It follows the fields
// by reflection, so it needs no switch over the ~250 node kinds.
type treeWalker struct {
	visit func(msg any)
	table func(name string) // called for each table, not for a CTE

	ctes map[string]int // number of visible CTEs with a name, as the server spells it
}

func (w *treeWalker) walk(m protoreflect.Message, parent any) {
	if !m.IsValid() {
		return
	}
	msg := m.Interface()
	switch msg := msg.(type) {
	case *pg_query.LockingClause:
		return // FOR UPDATE OF t: t is a name from the FROM clause
	case *pg_query.RangeVar:
		name, qualified := rangeVarName(msg)
		if name != "" && (qualified || w.ctes[msg.Relname] == 0 || isTarget(parent)) {
			w.table(name)
		}
	}
	w.visit(msg)

	var shown []string
	if stmt, ok := msg.(interface{ GetWithClause() *pg_query.WithClause }); ok {
		shown = w.with(stmt.GetWithClause())
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.Message() == nil || fd.IsMap() || fd.Name() == "with_clause":
		case fd.IsList():
			for i := 0; i < v.List().Len(); i++ {
				w.walk(v.List().Get(i).Message(), msg)
			}
		default:
			w.walk(v.Message(), msg)
		}
		return true
	})
	for _, name := range shown {
		w.ctes[name]--
	}
}

// with walks the CTEs of a WITH clause and returns their names, which stay
// visible. A CTE sees the ones before it, and with RECURSIVE all of its list.
func (w *treeWalker) with(clause *pg_query.WithClause) []string {
	var shown []string
	show := func(cte *pg_query.CommonTableExpr) {
		name := cte.GetCtename()
		w.ctes[name]++
		shown = append(shown, name)
	}
	if clause.GetRecursive() {
		for _, node := range clause.GetCtes() {
			show(node.GetCommonTableExpr())
		}
	}
	for _, node := range clause.GetCtes() {
		w.walk(node.ProtoReflect(), clause)
		if !clause.GetRecursive() {
			show(node.GetCommonTableExpr())
		}
	}
	return shown
}

// isTarget reports whether a RangeVar directly under parent is written to. That
// is always a real table, even if a CTE has the same name.
func isTarget(parent any) bool {
	switch parent.(type) {
	case *pg_query.InsertStmt, *pg_query.UpdateStmt, *pg_query.DeleteStmt, *pg_query.MergeStmt,
		*pg_query.IntoClause:
		return true
	}
	return false
}
