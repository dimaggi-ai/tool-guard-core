package engine

import "github.com/dimaggi-ai/tool-guard-core/pkg/domain"

// pendingReversibilityKey holds, in a field map built by flattenEnvelope, the
// call whose "reversibility" and "reversibility_risk" fields have not been
// computed yet. The NUL byte keeps it out of reach of a policy field name.
const pendingReversibilityKey = "\x00reversibility_pending"

// guardVerdictsKey holds, in a field map built by flattenEnvelope, the
// coding-agent shell guard answers already computed for the call, keyed by
// command and working directory. The reversibility risk and each
// command_classify guard rule ask the same question of the same command; the
// guard reads only the command, the working directory and the file system, so
// one evaluation asks it once.
const guardVerdictsKey = "\x00guard_verdicts"

// pendingReversibility is the call a pending field map computes its
// reversibility fields from.
type pendingReversibility struct {
	env       domain.ActionEnvelope
	classDone bool
}

type guardQuestion struct{ cmd, cwd string }

type guardAnswer struct{ verdict, reason string }

// ensureReversibility computes the pending reversibility class, and the risk
// too when withRisk is set, and stores them in the field map under the names
// FlattenEnvelope uses. It does nothing for a map whose fields were computed
// already. When both are stored the pending entry is removed, so the map is
// the one FlattenEnvelope returns.
func ensureReversibility(fields map[string]interface{}, withRisk bool) {
	p, ok := fields[pendingReversibilityKey].(*pendingReversibility)
	if !ok {
		return
	}
	if !p.classDone {
		class, why := ExplainReversibility(p.env)
		fields["reversibility"] = string(class)
		if why != "" {
			fields[reversibilityReasonKey] = why
		}
		p.classDone = true
	}
	if !withRisk {
		return
	}
	class, _ := fields["reversibility"].(string)
	// Reversibility risk: what else makes the call risky (reversibility_risk.go).
	// The floor escalates an unknown call only when this is not "none".
	risk, riskWhy := reversibilityRisk(p.env, ReversibilityClass(class), guardCwd(fields), func(cmd, cwd string) (string, string) {
		return classifyGuardFor(fields, cmd, cwd)
	})
	fields["reversibility_risk"] = risk
	if riskWhy != "" {
		fields[reversibilityRiskReasonKey] = riskWhy
	}
	delete(fields, pendingReversibilityKey)
}

// classifyGuardFor is ClassifyGuardCommand, answered once per command and
// working directory in a field map that carries the guardVerdictsKey memo.
func classifyGuardFor(fields map[string]interface{}, cmd, cwd string) (string, string) {
	memo, ok := fields[guardVerdictsKey].(map[guardQuestion]guardAnswer)
	if !ok {
		return ClassifyGuardCommand(cmd, cwd)
	}
	q := guardQuestion{cmd, cwd}
	if a, seen := memo[q]; seen {
		return a.verdict, a.reason
	}
	verdict, reason := ClassifyGuardCommand(cmd, cwd)
	memo[q] = guardAnswer{verdict, reason}
	return verdict, reason
}
