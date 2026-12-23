package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/dimaggi-ai/tool-guard-core/internal/jsoncheck"
	"github.com/dimaggi-ai/tool-guard-core/pkg/audit"
	"github.com/dimaggi-ai/tool-guard-core/pkg/domain"
	"github.com/dimaggi-ai/tool-guard-core/pkg/engine"
	"github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
)

// ── helpers ────────────────────────────────────────────────────────────────
// Small utilities shared across handlers / audit / policy loading.

func evaluatedAmountFromEnvelope(env *domain.ActionEnvelope) (float64, string) {
	return engine.EvaluatedAmount(env)
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func errBody(msg string) map[string]any { return map[string]any{"error": msg} }

// validateJSONDepth runs a streaming token walk to confirm the JSON
// in body never nests deeper than maxDepth. Defeats the recursive-JSON
// DoS class — real envelopes are flat objects with a single nested
// parameters map; the proxy default of 32 is well above legitimate use
// but far below what would let an attacker stack-overflow the decoder.
// The caller chooses maxDepth via the -max-envelope-depth flag.
func validateJSONDepth(body []byte, maxDepth int) error {
	return jsoncheck.ValidateDepth(body, maxDepth)
}

// envelopeJSONCheckOpts configures strict JSON duplicate-key and depth checks
// for /evaluate envelopes. Exact duplicate keys are rejected at every nesting
// depth; case-folded duplicates are also rejected on struct-decoded envelope
// objects (top-level ActionEnvelope, integrity, context, context.verified, and
// context.session_state) because Go's encoding/json matches struct fields
// case-insensitively.
func envelopeJSONCheckOpts(maxDepth int) jsoncheck.Options {
	return jsoncheck.Options{
		MaxDepth: maxDepth,
		FoldCase: func(path []string) bool {
			if len(path) == 0 {
				return true
			}
			if len(path) == 1 {
				return strings.EqualFold(path[0], "context") || strings.EqualFold(path[0], "integrity")
			}
			if strings.EqualFold(path[0], "context") {
				return strings.EqualFold(path[1], "verified") || strings.EqualFold(path[1], "session_state")
			}
			return false
		},
	}
}

// validateEnvelopeJSON enforces both the nesting depth cap and recursive
// duplicate-key rejection before decoding an ActionEnvelope.
func validateEnvelopeJSON(body []byte, maxDepth int) error {
	if err := validateJSONDepth(body, maxDepth); err != nil {
		return err
	}
	if json.Valid(body) {
		if err := jsoncheck.CheckDuplicateKeys(body, envelopeJSONCheckOpts(maxDepth)); err != nil {
			return fmt.Errorf("duplicate JSON key: %w", err)
		}
	}
	return nil
}

// timeoutFromMatchedRules selects timeout configuration only from matched
// enforcement-mode escalation rules. RuleResults are already ordered by
// policy priority, so the first qualifying non-zero value wins
// deterministically. Shadow rules are telemetry and must not mutate pending
// enforcement state. Returns 0 if none set so callers use the proxy default.
func timeoutFromMatchedRules(result *domain.EvaluationResult, policies []domain.Policy) int {
	for _, rr := range result.RuleResults {
		if !rr.Matched || rr.Effect != domain.EffectEscalate {
			continue
		}
		for _, p := range policies {
			if p.PolicyID != rr.PolicyID || p.Version != rr.PolicyVersion || p.Mode == domain.PolicyModeShadow {
				continue
			}
			for _, rule := range p.Rules {
				if rule.RuleID == rr.RuleID && rule.Effect == domain.EffectEscalate && rule.EffectConfig.TimeoutMinutes > 0 {
					return rule.EffectConfig.TimeoutMinutes
				}
			}
		}
	}
	return 0
}

// stampTraceProvenance stamps a trace before canonical hashing. Callers that
// evaluated a policy snapshot pass its hash explicitly. The fallback supports
// tests and defensive internal writers; production reload always precomputes
// policySetHash under the same lock as policies.
func (p *proxy) stampTraceProvenance(trace *domain.DecisionTrace, policySetHash string) error {
	if policySetHash == "" {
		p.mu.RLock()
		policySetHash = p.policySetHash
		policies := p.policies
		p.mu.RUnlock()
		if policySetHash == "" {
			var err error
			policySetHash, err = policyload.PolicySetHash(policies)
			if err != nil {
				return fmt.Errorf("hash policy set for audit provenance: %w", err)
			}
		}
	}
	engineVersion := p.engineVersion
	if engineVersion == "" {
		engineVersion = resolvedEngineVersion()
	}
	return audit.StampProvenance(trace, engineVersion, policySetHash)
}

// receiptForAppendedTrace derives optional response metadata after appendTrace
// has returned successfully. Failure is intentionally local: a receipt is
// never an input to authorization and must not weaken or delay the decision.
func receiptForAppendedTrace(trace *domain.DecisionTrace) *audit.DecisionReceipt {
	receipt := audit.NewDecisionReceipt(trace)
	if receipt == nil {
		traceID := ""
		if trace != nil {
			traceID = trace.TraceID
		}
		log.Printf("tg-proxy: could not construct receipt for appended trace %q", traceID)
	}
	return receipt
}

// emitBoundaryDeny writes an audit trace for a deny that happens
// BEFORE the engine evaluates (rate-limit overflow, fail-closed
// no-policies). These decisions are real enforcement events and must
// enter the hash chain so a verifier can replay them — otherwise the
// chain has a gap between the last engine-evaluated trace and the
// next one, and "what got denied" is unrecoverable.
//
// The trace carries the boundary reason as DecisionReason; no rule
// results since no rule fired. Errors are logged but never propagate
// to the caller — the deny response must still go out even if audit
// append failed; that's a separate failure surfaced via metrics. A non-nil
// return is safe to attach to the boundary response because appendTrace
// completed successfully.
func (p *proxy) emitBoundaryDeny(env *domain.ActionEnvelope, reason string, mode domain.PolicyMode, policySetHash string) *audit.DecisionReceipt {
	amount, amountStatus := evaluatedAmountFromEnvelope(env)
	trace := domain.DecisionTrace{
		TraceID:           fmt.Sprintf("trc-%d", time.Now().UnixNano()),
		Timestamp:         time.Now().UTC(),
		OrgID:             env.OrgID,
		EnvelopeID:        env.EnvelopeID,
		AgentID:           env.AgentID,
		AgentVersion:      env.AgentVersion,
		SessionID:         env.SessionID,
		TurnNumber:        env.TurnNumber,
		ToolName:          env.ToolName,
		ToolGroup:         env.ToolGroup,
		Amount:            amount,
		AmountParseStatus: amountStatus,
		Decision:          domain.DecisionDenied,
		ActionTaken:       domain.ActionDenied,
		DecisionReason:    reason,
		Mode:              mode,
	}
	if err := p.stampTraceProvenance(&trace, policySetHash); err != nil {
		log.Printf("tg-proxy: emitBoundaryDeny provenance: %v", err)
		p.auditFailureCount.Add(1)
		return nil
	}
	if err := p.appendTrace(&trace); err != nil {
		log.Printf("tg-proxy: emitBoundaryDeny audit: %v", err)
		p.auditFailureCount.Add(1)
		return nil
	}
	return receiptForAppendedTrace(&trace)
}

// emitEscalationResolution writes an audit trace for the human
// decision on a previously-escalated request. The DecisionTrace carries
// the new state (allowed if approved, denied if denied) so the chain
// records the FINAL outcome alongside the original escalate event.
//
// AgentID/SessionID/OrgID/Tool* are copied from the original envelope
// so the trace is queryable on the same identity axes as the rest of
// the chain.
func (p *proxy) emitEscalationResolution(e *Escalation, approved bool) (*domain.DecisionTrace, error) {
	var (
		decision    domain.Decision
		actionTaken domain.ActionTaken
		reason      string
	)
	if approved {
		decision = domain.DecisionAllowed
		actionTaken = domain.ActionAllowed
		reason = fmt.Sprintf("escalation %s approved by %q: %s", e.ID, e.Approver, e.ApproverReason)
	} else {
		decision = domain.DecisionDenied
		actionTaken = domain.ActionDenied
		reason = fmt.Sprintf("escalation %s denied by %q: %s", e.ID, e.Approver, e.ApproverReason)
	}
	amount, amountStatus := evaluatedAmountFromEnvelope(&e.Envelope)
	trace := domain.DecisionTrace{
		TraceID:           fmt.Sprintf("trc-%d", time.Now().UnixNano()),
		Timestamp:         time.Now().UTC(),
		OrgID:             e.Envelope.OrgID,
		EnvelopeID:        e.Envelope.EnvelopeID,
		AgentID:           e.Envelope.AgentID,
		AgentVersion:      e.Envelope.AgentVersion,
		SessionID:         e.Envelope.SessionID,
		TurnNumber:        e.Envelope.TurnNumber,
		ToolName:          e.Envelope.ToolName,
		ToolGroup:         e.Envelope.ToolGroup,
		Amount:            amount,
		AmountParseStatus: amountStatus,
		Decision:          decision,
		ActionTaken:       actionTaken,
		DecisionReason:    reason,
	}
	if err := p.stampTraceProvenance(&trace, ""); err != nil {
		log.Printf("tg-proxy: emitEscalationResolution provenance: %v", err)
		p.auditFailureCount.Add(1)
		return nil, err
	}
	if err := p.appendTraceDurable(&trace); err != nil {
		log.Printf("tg-proxy: emitEscalationResolution audit: %v", err)
		p.auditFailureCount.Add(1)
		return nil, err
	}
	return &trace, nil
}

// emitEscalationExpiry durably records the deny-by-timeout transition before
// the store publishes EscExpired.
func (p *proxy) emitEscalationExpiry(e *Escalation) error {
	amount, amountStatus := evaluatedAmountFromEnvelope(&e.Envelope)
	trace := domain.DecisionTrace{
		TraceID:           fmt.Sprintf("trc-%d", time.Now().UnixNano()),
		Timestamp:         time.Now().UTC(),
		EnvelopeID:        e.Envelope.EnvelopeID,
		AgentID:           e.Envelope.AgentID,
		AgentVersion:      e.Envelope.AgentVersion,
		SessionID:         e.Envelope.SessionID,
		TurnNumber:        e.Envelope.TurnNumber,
		OrgID:             e.Envelope.OrgID,
		ToolName:          e.Envelope.ToolName,
		ToolGroup:         e.Envelope.ToolGroup,
		Amount:            amount,
		AmountParseStatus: amountStatus,
		Decision:          domain.DecisionDenied,
		ActionTaken:       domain.ActionDenied,
		DecisionReason:    fmt.Sprintf("escalation %s expired without approval", e.ID),
		Mode:              domain.PolicyModeEnforcement,
	}
	if err := p.stampTraceProvenance(&trace, ""); err != nil {
		log.Printf("tg-proxy: emitEscalationExpiry provenance: %v", err)
		p.auditFailureCount.Add(1)
		return err
	}
	if err := p.appendTraceDurable(&trace); err != nil {
		log.Printf("tg-proxy: emitEscalationExpiry audit: %v", err)
		p.auditFailureCount.Add(1)
		return err
	}
	return nil
}

// splitCommaPaths parses a comma-separated path list into a slice, trimming
// blanks. Values are left as-is; engine.ViolatesProtectedPaths cleans them.
func splitCommaPaths(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// short truncates a hash for log output.
func short(h string) string {
	if h == "" {
		return "(empty)"
	}
	if len(h) <= 19 {
		return h
	}
	return h[:19] + "…"
}
