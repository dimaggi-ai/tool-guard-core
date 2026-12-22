// Package mysqlread classifies MySQL input the way every MySQL and MariaDB
// server can read it. Both MySQL classifiers use it: pkg/sqlguard/lite and
// the opt-in pkg/sqlguard/mysql.
package mysqlread

import (
	"slices"
	"sort"

	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard"
	"github.com/dimaggi-ai/tool-guard-core/pkg/sqlguard/internal/lexer"
)

// Classifier classifies one reading of an input. It returns StmtCount 0 for a
// reading without statements.
type Classifier func(reading string) (sqlguard.Classification, error)

// Classify calls classify once for each different reading of sql and merges
// the results with Strictest. The readings differ only when sql has version
// comments. A reading without statements adds nothing; when no reading has
// one, the result has StmtCount 0. A reading that does not lex or that
// classify rejects fails the whole input: the guard cannot tell which server
// runs it.
func Classify(sql string, opts lexer.Options, classify Classifier) (sqlguard.Classification, error) {
	return classifyReadings(sql, opts, classify, false)
}

// ClassifyLexed is Classify, but skips a reading that does not lex.
func ClassifyLexed(sql string, opts lexer.Options, classify Classifier) (sqlguard.Classification, error) {
	return classifyReadings(sql, opts, classify, true)
}

func classifyReadings(sql string, opts lexer.Options, classify Classifier, skipUnlexed bool) (sqlguard.Classification, error) {
	servers, err := lexer.MySQLServers(sql)
	if err != nil {
		return sqlguard.Classification{}, err
	}
	var merged sqlguard.Classification
	done := map[string]struct{}{}
	for _, server := range servers {
		reading, err := server.Read(sql, opts)
		if err != nil && skipUnlexed {
			continue
		}
		if err != nil {
			return sqlguard.Classification{}, err
		}
		if _, ok := done[reading]; ok {
			continue
		}
		done[reading] = struct{}{}
		cl, err := classify(reading)
		if err != nil {
			return sqlguard.Classification{}, err
		}
		merged = Strictest(merged, cl)
	}
	return merged, nil
}

// Strictest merges two readings of one input, so that a policy check that
// either of them fails also fails on the result. Different statement lists
// give one longer list, which is no longer a single statement. A reading
// without statements leaves the other one unchanged.
func Strictest(a, b sqlguard.Classification) sqlguard.Classification {
	if a.StmtCount == 0 {
		return b
	}
	if b.StmtCount == 0 {
		return a
	}
	a.TopLevelKinds = mergeKinds(a.TopLevelKinds, b.TopLevelKinds)
	a.StmtCount = len(a.TopLevelKinds)
	a.Functions = union(a.Functions, b.Functions)
	a.FunctionsQualified = union(a.FunctionsQualified, b.FunctionsQualified)
	a.Tables = union(a.Tables, b.Tables)
	a.UsesProgram = a.UsesProgram || b.UsesProgram
	a.UsesDynamicSQL = a.UsesDynamicSQL || b.UsesDynamicSQL
	a.MutatesViaCTE = a.MutatesViaCTE || b.MutatesViaCTE
	a.ReadOnly = a.ReadOnly && b.ReadOnly
	return a
}

// mergeKinds returns the longer list and the kinds only the other one has.
func mergeKinds(a, b []sqlguard.Kind) []sqlguard.Kind {
	if len(b) > len(a) {
		a, b = b, a
	}
	out := slices.Clone(a)
	for _, k := range b {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
