//go:build sqlite_strict

// Package sqlite provides a Classifier for SQLite SQL strings using
// github.com/rqlite/sql — a pure-Go SQLite SQL parser maintained as
// part of the rqlite distributed-SQLite project.
//
// Parser coverage is the rqlite-useful subset (everything DML/DDL/DCL
// plus PRAGMA, REINDEX, ANALYZE, CREATE TRIGGER). Statement shapes
// outside that subset (VACUUM, ATTACH DATABASE, DETACH, SAVEPOINT,
// RELEASE, EXPLAIN) currently return parse errors — the classifier
// surfaces them as parse errors and the engine fail-closes to deny.
// That's the correct outcome for those statements in an
// agentic-DB-access policy anyway.
package sqlite

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/rqlite/sql"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
)

const Dialect = "sqlite"

func init() {
	sqlguard.Register(&classifier{})
}

type classifier struct{}

func (classifier) Dialect() string { return Dialect }

func (c classifier) Classify(in string) (_ sqlguard.Classification, err error) {
	// rqlite/sql panics on a few statements, for example
	// CREATE TABLE t (CONSTRAINT c CHECK (a > 1), a). Report them as errors.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("sqlite parse: the parser failed: %v", r)
		}
	}()
	// Pre-classifier: rqlite/sql doesn't grammar-parse some SQLite
	// statements that are nevertheless real (VACUUM, ATTACH DATABASE,
	// DETACH DATABASE).
	// Detect their first keyword and surface them as explicit Kinds so
	// policies can route them, rather than letting them fall through
	// to a parse-error fail-closed.
	if cl, hit, err := preClassify(in); hit || err != nil {
		return cl, err
	}
	stmts, err := parseAll(in)
	if err != nil {
		return sqlguard.Classification{}, fmt.Errorf("sqlite parse: %w", err)
	}
	cl := sqlguard.Classification{Dialect: Dialect, StmtCount: len(stmts)}

	funcSet := map[string]struct{}{}
	tableSet := map[string]struct{}{}
	for _, stmt := range stmts {
		kind := topLevelKind(stmt)
		cl.TopLevelKinds = append(cl.TopLevelKinds, kind)
		switch kind {
		case sqlguard.KindCall, sqlguard.KindExecute, sqlguard.KindPrepare, sqlguard.KindDo:
			cl.UsesDynamicSQL = true
		}
		// Triggers carry an arbitrary statement body — treat as dynamic.
		if _, ok := stmt.(*sql.CreateTriggerStatement); ok {
			cl.UsesDynamicSQL = true
		}
		w := &astWalker{
			funcs:  funcSet,
			tables: tableSet,
			ctes:   map[string]int{},
		}
		if _, err := sql.Walk(w, stmt); err != nil {
			return sqlguard.Classification{}, fmt.Errorf("sqlite walk: %w", err)
		}
	}
	if len(funcSet) > 0 {
		cl.Functions = make([]string, 0, len(funcSet))
		cl.FunctionsQualified = make([]string, 0, len(funcSet))
		for fn := range funcSet {
			cl.Functions = append(cl.Functions, fn)
			cl.FunctionsQualified = append(cl.FunctionsQualified, fn)
		}
		sort.Strings(cl.Functions)
		sort.Strings(cl.FunctionsQualified)
	}
	if len(tableSet) > 0 {
		cl.Tables = make([]string, 0, len(tableSet))
		for tbl := range tableSet {
			cl.Tables = append(cl.Tables, tbl)
		}
		sort.Strings(cl.Tables)
	}

	cl.ReadOnly = cl.IsPureSelect() && !cl.UsesDynamicSQL && !cl.UsesProgram && !cl.MutatesViaCTE
	return cl, nil
}

// parseAll uses rqlite/sql's Parser to consume every statement in the
// input separated by top-level semicolons.
func parseAll(text string) ([]sql.Statement, error) {
	p := sql.NewParser(strings.NewReader(text))
	var out []sql.Statement
	for {
		stmt, err := p.ParseStatement()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if stmt == nil {
			break
		}
		out = append(out, stmt)
	}
	return out, nil
}

func topLevelKind(stmt sql.Statement) sqlguard.Kind {
	switch stmt.(type) {
	case *sql.SelectStatement:
		return sqlguard.KindSelect
	case *sql.InsertStatement:
		return sqlguard.KindInsert
	case *sql.UpdateStatement:
		return sqlguard.KindUpdate
	case *sql.DeleteStatement:
		return sqlguard.KindDelete
	case *sql.CreateTableStatement,
		*sql.CreateIndexStatement,
		*sql.CreateViewStatement,
		*sql.CreateTriggerStatement,
		*sql.CreateVirtualTableStatement:
		return sqlguard.KindCreate
	case *sql.DropTableStatement,
		*sql.DropIndexStatement,
		*sql.DropViewStatement,
		*sql.DropTriggerStatement:
		return sqlguard.KindDrop
	case *sql.AlterTableStatement:
		return sqlguard.KindAlter
	case *sql.BeginStatement,
		*sql.CommitStatement,
		*sql.RollbackStatement,
		*sql.SavepointStatement,
		*sql.ReleaseStatement:
		return sqlguard.KindTransaction
	case *sql.PragmaStatement:
		// PRAGMA is the SQLite "set" — flag as KindSet for policy
		// purposes; operators almost always want to forbid PRAGMA
		// from an agent path.
		return sqlguard.KindSet
	case *sql.ReindexStatement, *sql.AnalyzeStatement:
		return sqlguard.KindOther
	}
	return sqlguard.KindOther
}

type astWalker struct {
	funcs  map[string]struct{}
	tables map[string]struct{}
	ctes   map[string]int          // number of visible CTEs with a name, see foldName
	target *sql.QualifiedTableName // the table of UPDATE or DELETE, never a CTE
}

func (w *astWalker) addTable(schema, name *sql.Ident) {
	if name == nil || name.Name == "" {
		return
	}
	tbl := strings.ToLower(name.Name)
	if schema != nil && schema.Name != "" {
		tbl = strings.ToLower(schema.Name) + "." + tbl
	}
	w.tables[tbl] = struct{}{}
}

// addRead adds a table that the statement reads, but not a visible CTE.
func (w *astWalker) addRead(schema, name *sql.Ident) {
	if schema == nil && name != nil && w.ctes[foldName(name.Name)] > 0 {
		return
	}
	w.addTable(schema, name)
}

// foldName returns the form of a name that SQLite compares. It ignores the case
// of ASCII letters only.
func foldName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, name)
}

// withClause returns the WITH clause of a statement.
func withClause(node sql.Node) *sql.WithClause {
	switch n := node.(type) {
	case *sql.SelectStatement:
		return n.WithClause
	case *sql.InsertStatement:
		return n.WithClause
	case *sql.UpdateStatement:
		return n.WithClause
	case *sql.DeleteStatement:
		return n.WithClause
	}
	return nil
}

// showCTEs changes how many CTEs with the names from the WITH clause of node are
// visible. In SQLite the whole statement sees them, and so does each CTE of the
// list.
func (w *astWalker) showCTEs(node sql.Node, change int) {
	with := withClause(node)
	if with == nil {
		return
	}
	for _, cte := range with.CTEs {
		if cte != nil && cte.TableName != nil {
			w.ctes[foldName(cte.TableName.Name)] += change
		}
	}
}

func (w *astWalker) Visit(node sql.Node) (sql.Visitor, sql.Node, error) {
	w.showCTEs(node, 1)
	switch n := node.(type) {
	case *sql.Call:
		if n.Name != nil && n.Name.Name != "" {
			w.funcs[strings.ToLower(n.Name.Name)] = struct{}{}
		}
	case *sql.WithClause:
		for _, cte := range n.CTEs {
			// rqlite/sql's Walk does not descend into WithClause.CTEs,
			// so walk each CTE query explicitly to collect both tables
			// and functions referenced inside CTE bodies.
			if cte == nil || cte.Select == nil {
				continue
			}
			if _, err := sql.Walk(w, cte.Select); err != nil {
				return nil, nil, err
			}
		}
	case sql.SelectExpr:
		// Walk does not enter a subquery in an expression, and not the operand
		// of ISNULL and NOTNULL below.
		if _, err := sql.Walk(w, n.SelectStatement); err != nil {
			return nil, nil, err
		}
	case *sql.Null:
		if _, err := sql.Walk(w, n.X); err != nil {
			return nil, nil, err
		}
	case *sql.BinaryExpr:
		if n.Op == sql.IN || n.Op == sql.NOTIN {
			switch table := n.Y.(type) { // a IN t, a IN main.t
			case *sql.Ident:
				w.addRead(nil, table)
			case *sql.QualifiedRef:
				w.addRead(table.Table, table.Column)
			}
		}
	case *sql.UpdateStatement:
		w.target = n.Table
	case *sql.DeleteStatement:
		w.target = n.Table
	case *sql.QualifiedTableName:
		if n == w.target {
			w.addTable(n.Schema, n.Name)
		} else {
			w.addRead(n.Schema, n.Name)
		}
	case *sql.InsertStatement:
		w.addTable(n.Schema, n.Table)
	case *sql.CreateTableStatement:
		w.addTable(n.Schema, n.Name)
	case *sql.DropTableStatement:
		w.addTable(n.Schema, n.Name)
	case *sql.AlterTableStatement:
		w.addTable(n.Schema, n.Name)
	case *sql.CreateIndexStatement:
		w.addTable(n.Schema, n.Table)
	case *sql.CreateTriggerStatement:
		w.addTable(nil, n.Table)
	case *sql.CreateVirtualTableStatement:
		w.addTable(n.Schema, n.Name)
	}
	return w, node, nil
}

func (w *astWalker) VisitEnd(node sql.Node) (sql.Node, error) {
	w.showCTEs(node, -1)
	return node, nil
}
