package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

// nonFiniteDenied evaluates one deny rule over params.
func nonFiniteDenied(t *testing.T, cond domain.Condition, params string) bool {
	t.Helper()
	pol := makePolicy([]domain.Rule{{RuleID: "r", Effect: domain.EffectDeny, Conditions: cond}})
	pol.Scope = domain.PolicyScope{ToolNames: []string{"transfer_funds"}}
	res := NewEvaluator().Evaluate(&domain.ActionEnvelope{
		OrgID: "org-001", ToolName: "transfer_funds", Parameters: json.RawMessage(params),
	}, []domain.Policy{pol}, domain.PolicyModeEnforcement)
	return res.ActionTaken == domain.ActionDenied
}

func TestUncomparableOrderingFiresUnderNot(t *testing.T) {
	not := func(c domain.Condition) domain.Condition { return domain.Condition{Not: &c} }
	for _, op := range []domain.Operator{domain.OpGt, domain.OpGte, domain.OpLt, domain.OpLte, domain.OpGtField, domain.OpLtField} {
		leaf := domain.Condition{Field: "parameters.score", Operator: op, Value: 10.0}
		if op == domain.OpGtField || op == domain.OpLtField {
			leaf.Value = "parameters.limit"
		}
		never := domain.Condition{Field: "parameters.limit", Operator: domain.OpEq, Value: 99.0}
		always := domain.Condition{Field: "parameters.limit", Operator: domain.OpEq, Value: 10.0}
		shapes := map[string]domain.Condition{
			"plain":       leaf,
			"not":         not(leaf),
			"not not":     not(not(leaf)),
			"not not not": not(not(not(leaf))),
			"not or":      not(domain.Condition{Or: []domain.Condition{never, leaf}}),
			"not and":     not(domain.Condition{And: []domain.Condition{always, leaf}}),
			"and not":     {And: []domain.Condition{always, not(leaf)}},
			"or not":      {Or: []domain.Condition{never, not(leaf)}},
		}
		for name, cond := range shapes {
			for _, v := range []string{`"NaN"`, `"Inf"`, `"-Inf"`, `"abc"`, `1e999`, `-1e999`, `"1e999"`, `{}`, `null`} {
				if !nonFiniteDenied(t, cond, `{"score": `+v+`, "limit": 10}`) {
					t.Errorf("%s %s %s: allowed, want denied", name, op, v)
				}
			}
		}
	}
	// A finite value keeps the plain meaning of not.
	lt := domain.Condition{Field: "parameters.score", Operator: domain.OpLt, Value: 10.0}
	if nonFiniteDenied(t, not(lt), `{"score": 5}`) || !nonFiniteDenied(t, not(lt), `{"score": 15}`) {
		t.Error("not lt 10 changed for finite values")
	}
}

func TestOutOfRangeNumberKeepsOtherParameters(t *testing.T) {
	for _, extra := range []string{`"x": 1e999`, `"x": {"y": [1, -1e999]}`} {
		params := `{"score": 99, "kind": "wire", "nested": {"n": 7}, ` + extra + `}`
		for _, cond := range []domain.Condition{
			{Field: "parameters.score", Operator: domain.OpGt, Value: 10.0},
			{Field: "parameters.kind", Operator: domain.OpEq, Value: "wire"},
			{Field: "parameters.nested.n", Operator: domain.OpEq, Value: 7.0},
		} {
			if !nonFiniteDenied(t, cond, params) {
				t.Errorf("%s %s with %s: allowed, want denied", cond.Field, cond.Operator, extra)
			}
		}
	}
	env := &domain.ActionEnvelope{}
	env.Context.AgentSupplied = json.RawMessage(`{"note": "n", "x": 1e999}`)
	if FlattenEnvelope(env)["context.agent_supplied.note"] != "n" {
		t.Error("agent-supplied context was dropped")
	}
}

func TestOutOfRangeNumberKeepsProtectedPathCheck(t *testing.T) {
	prefixes := []string{"/srv/app/guarded.json"}
	for _, tc := range []struct{ tool, params string }{
		{"Write", `"file_path": "/srv/app/guarded.json"`},
		{"Bash", `"command": "rm /srv/app/guarded.json"`},
		// Only the frozen floor denies this command.
		{"Bash", `"command": "touch file{1..100}.txt"`},
	} {
		for _, extra := range []string{``, `, "x": 1e999`, `, "x": {"y": [-1e999]}`, `, "x": 1` + strings.Repeat("0", 400)} {
			params := `{` + tc.params + extra + `}`
			env := &domain.ActionEnvelope{ToolName: tc.tool, Parameters: json.RawMessage(params)}
			if hit, _ := ViolatesProtectedPaths(env, prefixes); !hit {
				t.Errorf("%s %.90s: protected path not reported", tc.tool, params)
			}
			if string(env.Parameters) != params {
				t.Errorf("%s: the check changed the parameters of the call", tc.tool)
			}
		}
	}
	// A number in "command" is no command text, so the check reads "cmd".
	for _, number := range []string{`5`, `1e999`} {
		params := `{"command": ` + number + `, "cmd": "touch file{1..100}.txt"}`
		env := &domain.ActionEnvelope{ToolName: "Bash", Parameters: json.RawMessage(params)}
		if hit, _ := ViolatesProtectedPaths(env, prefixes); !hit {
			t.Errorf("%s: protected path not reported", params)
		}
	}
}

func TestNonFiniteEqualityUnchanged(t *testing.T) {
	for _, tc := range []struct {
		op    domain.Operator
		value interface{}
		got   string
		want  bool
	}{
		{domain.OpEq, "Infinity", "Inf", true},
		{domain.OpIn, []interface{}{"infinity"}, "Inf", true},
		{domain.OpNeq, "Infinity", "Inf", false},
		{domain.OpNeq, "NaN", "NaN", true},
		{domain.OpNotIn, []interface{}{"NaN"}, "NaN", true},
	} {
		cond := domain.Condition{Field: "parameters.score", Operator: tc.op, Value: tc.value}
		if got := nonFiniteDenied(t, cond, `{"score": "`+tc.got+`"}`); got != tc.want {
			t.Errorf("%q %s %v: fired=%v, want %v", tc.got, tc.op, tc.value, got, tc.want)
		}
	}
}
