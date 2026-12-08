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
