package engine

import (
	"encoding/json"
	"testing"

	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
)

func TestNonFiniteStringNumericFailsClosed(t *testing.T) {
	ev := NewEvaluator()
	pol := makePolicy([]domain.Rule{
		{
			RuleID: "block-high-risk",
			Effect: domain.EffectDeny,
			Conditions: domain.Condition{
				Field: "parameters.score", Operator: domain.OpGt, Value: 10.0,
			},
		},
	})
	pol.Scope = domain.PolicyScope{ToolNames: []string{"transfer_funds"}}

	for _, payload := range []string{`{"score": "NaN"}`, `{"score": "+Inf"}`, `{"score": "-Inf"}`, `{"score": "Infinity"}`} {
		env := &domain.ActionEnvelope{
			OrgID:      "org-001",
			ToolName:   "transfer_funds",
			Parameters: json.RawMessage(payload),
		}
		res := ev.Evaluate(env, []domain.Policy{pol}, domain.PolicyModeEnforcement)
		if res.ActionTaken != domain.ActionDenied {
			t.Errorf("payload %s: got ActionTaken=%s, want denied (fail-closed)", payload, res.ActionTaken)
		}
	}
}

func TestNonFiniteNumericFiresEveryOrderingOperator(t *testing.T) {
	for _, op := range []domain.Operator{domain.OpGt, domain.OpGte, domain.OpLt, domain.OpLte, domain.OpGtField, domain.OpLtField} {
		for _, v := range []string{"NaN", "+Inf", "-Inf"} {
			var value interface{} = 10.0
			if op == domain.OpGtField || op == domain.OpLtField {
				value = "parameters.limit"
			}
			res := NewEvaluator().Evaluate(&domain.ActionEnvelope{
				OrgID: "org-001", ToolName: "transfer_funds",
				Parameters: json.RawMessage(`{"score": "` + v + `", "limit": 10}`),
			}, []domain.Policy{func() domain.Policy {
				p := makePolicy([]domain.Rule{{RuleID: "r", Effect: domain.EffectDeny,
					Conditions: domain.Condition{Field: "parameters.score", Operator: op, Value: value}}})
				p.Scope = domain.PolicyScope{ToolNames: []string{"transfer_funds"}}
				return p
			}()}, domain.PolicyModeEnforcement)
			if res.ActionTaken != domain.ActionDenied {
				t.Errorf("%s %s: got %s, want denied", v, op, res.ActionTaken)
			}
		}
	}
}
