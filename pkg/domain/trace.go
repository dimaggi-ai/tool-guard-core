package domain

import (
	"encoding/json"
	"time"
)

// Decision represents the overall evaluation outcome.
type Decision string

const (
	DecisionAllowed   Decision = "allowed"
	DecisionDenied    Decision = "denied"
	DecisionEscalated Decision = "escalated"
	DecisionFlagged   Decision = "flagged"
)

// ActionTaken represents what actually happened (differs from decision in shadow mode).
type ActionTaken string

const (
	ActionAllowed       ActionTaken = "allowed"
	ActionDenied        ActionTaken = "denied"
	ActionEscalated     ActionTaken = "escalated"
	ActionFlagged       ActionTaken = "flagged"
	ActionAllowedShadow ActionTaken = "allowed_shadow" // Shadow mode: would have denied/escalated
)

// DecisionTrace is the immutable, tamper-evident audit record for every evaluation.
// Spec: 03_Decision_Trace_v0
type DecisionTrace struct {
	// Identity
	TraceID    string    `json:"trace_id"`
	Timestamp  time.Time `json:"timestamp"`
	OrgID      string    `json:"org_id"`
	EnvelopeID string    `json:"envelope_id"`

	// Snapshot of the envelope (with redacted params only)
	AgentID      string `json:"agent_id"`
	AgentVersion string `json:"agent_version,omitempty"`
	SessionID    string `json:"session_id"`
	TurnNumber   int    `json:"turn_number,omitempty"`
	ToolName     string `json:"tool_name"`
	ToolGroup    string `json:"tool_group"`
	// Amount must always be serialized. Canonical v2 hashes the exact IEEE-754
	// bits, including the sign bit on negative zero; omitting a zero value would
	// make a freshly written -0 record deserialize as +0 and fail verification.
	Amount float64 `json:"amount"`
	// AmountParseStatus records whether Amount is the parsed envelope value or
	// the fail-closed sentinel used when the input amount was malformed. v2
	// binds both fields so an audit record matches the numeric value evaluated.
	AmountParseStatus string `json:"amount_parse_status,omitempty"`

	// Evaluation result
	Decision       Decision    `json:"decision"`
	ActionTaken    ActionTaken `json:"action_taken"`
	DecisionReason string      `json:"decision_reason,omitempty"` // Human-readable explanation
	Mode           PolicyMode  `json:"mode"`

	// Rule evaluation details
	PoliciesMatched int          `json:"policies_matched"`
	RulesEvaluated  int          `json:"rules_evaluated"`
	RulesTriggered  int          `json:"rules_triggered"`
	RuleResults     []RuleResult `json:"rule_results"`
	// AppliedRuleResults contains only matched rules that contributed to the
	// action actually taken. It differs from RuleResults when shadow telemetry
	// has a stricter raw decision than an enforcement policy.
	AppliedRuleResults []RuleResult `json:"applied_rule_results,omitempty"`

	// Aggregate-decision and applied-action citations can differ in mixed mode.
	PrimaryCitation        *Citation `json:"primary_citation,omitempty"`
	AppliedPrimaryCitation *Citation `json:"applied_primary_citation,omitempty"`

	// Suggested response (persisted for audit trail)
	SuggestedResponse string `json:"suggested_response,omitempty"`

	// Near-miss flag
	IsNearMiss bool `json:"is_near_miss"`

	// Escalation tracking
	EscalationID *string    `json:"escalation_id,omitempty"`
	EscalatedTo  string     `json:"escalated_to,omitempty"`
	EscalatedAt  *time.Time `json:"escalated_at,omitempty"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
	Resolution   string     `json:"resolution,omitempty"` // approved, denied, timeout

	// Integrity (hash chain)
	// CanonicalVersion selects the byte-exact hash schema. Records written
	// before v2 omitted this field; verifiers interpret an absent value as v1.
	CanonicalVersion  string `json:"_canonical_v,omitempty"`
	TraceHash         string `json:"trace_hash"`
	PreviousTraceHash string `json:"previous_trace_hash,omitempty"`
	SignedBy          string `json:"signed_by,omitempty"` // Proxy instance ID

	// Provenance. New audit writers stamp all three before hashing. They are
	// optional on the wire only so pre-v2 records remain decodable and
	// verifiable; a v2 canonical record requires every value.
	EngineVersion string `json:"engine_version,omitempty"`
	PolicySetHash string `json:"policy_set_hash,omitempty"`
	SchemaVersion string `json:"schema_version,omitempty"`

	// Redacted parameters
	ParametersRedacted []byte `json:"parameters_redacted,omitempty"`

	// Context snapshot (self-contained trace for audit)
	ContextSnapshot json.RawMessage `json:"context_snapshot,omitempty"`

	// Timing
	EvaluationDurationMs float64 `json:"evaluation_duration_ms"`

	// Agent LLM usage on the upstream model call this tool call was part of.
	// Populated when the proxy can read usage headers from the agent's LLM
	// response (e.g. via the agent SDK / MCP bridge). Distinct from
	// DeepEvalResult.TokensIn/Out, which records Tool Guard's OWN internal
	// hybrid-eval model usage. Powers the token-spend velocity rules.
	AgentTokensIn   int     `json:"agent_tokens_in,omitempty"`
	AgentTokensOut  int     `json:"agent_tokens_out,omitempty"`
	AgentLLMCostUSD float64 `json:"agent_llm_cost_usd,omitempty"`

	// DeepEvalResult, when non-nil, records a hybrid-eval outcome supplied by
	// an integration. Captured here so the audit chain can preserve historical
	// outcomes even though the policy schema no longer accepts deep_evaluation.
	DeepEvalResult *DeepEvalRecord `json:"deep_eval_result,omitempty"`

	// JudgeEvaluations holds one record per llm_classify judge call made
	// for this decision, including the calls whose verdict was safe and
	// did not fire a rule. Hashed from canonical v3 on.
	JudgeEvaluations []JudgeRecord `json:"judge_evaluations,omitempty"`
}

// Judge statuses. A status other than JudgeStatusOK means the judge gave
// no usable answer; the rule then fails closed.
const (
	JudgeStatusOK          = "ok"          // the judge answered with a label from the closed set
	JudgeStatusUnavailable = "unavailable" // the endpoint could not be reached or answered with a server error
	JudgeStatusTimeout     = "timeout"     // the call did not end within timeout_seconds
	JudgeStatusRefused     = "refused"     // the model or the endpoint declined to classify
	JudgeStatusMalformed   = "malformed"   // an answer arrived but could not be read, or the input could not be judged
)

// Judge verdicts.
const (
	JudgeVerdictForbidden = "forbidden" // a forbidden category at or above the confidence floor
	JudgeVerdictSafe      = "safe"      // safe at or above the confidence floor
	JudgeVerdictNone      = "none"      // no verdict: the judge failed, or answered below the floor
)

// JudgeRecord is the audit projection of one llm_classify judge call. It
// never holds the judged text: InputHMAC is a keyed hash of it, so equal
// inputs can be counted and matched without the chain revealing them.
type JudgeRecord struct {
	RuleID        string `json:"rule_id"`
	PolicyID      string `json:"policy_id"`
	PolicyVersion int    `json:"policy_version"`
	// Backend is "ollama", "systemone", or "hook" (a test or dry-run
	// classifier installed with SetLLMClassifyHook).
	Backend string `json:"backend"`
	Status  string `json:"status"`
	Verdict string `json:"verdict"`
	// Category is the label the judge returned. Empty unless Status is ok.
	Category string `json:"category,omitempty"`
	// Confidence is the judge's confidence in Category, in [0, 1].
	Confidence        float64 `json:"confidence,omitempty"`
	Model             string  `json:"model"`
	PromptTemplateVer string  `json:"prompt_template_version"`
	// PromptSHA256 is the SHA-256 of the prompt template as sent, with the
	// policy's labels filled in and the judged text left out.
	PromptSHA256 string `json:"prompt_sha256"`
	LatencyMs    int64  `json:"latency_ms"`
	ErrClass     string `json:"error_class,omitempty"`
	// InputHMAC is "hmac-sha256:<hex>" over the judged text (and image URL),
	// keyed with the key InputKeyID names. Empty when no key is configured.
	InputHMAC  string `json:"input_hmac,omitempty"`
	InputKeyID string `json:"input_key_id,omitempty"`
	// Fired reports whether this judge call made its condition match.
	Fired bool `json:"fired"`
}

// DeepEvalRecord is the per-trace projection of gemma.Result that gets
// hashed into the audit chain. It excludes the live elapsed Duration type
// (Go-only) and only carries the wire-stable fields.
//
// Adding fields here MUST bump the canonical-trace version (see
// pkg/audit/canonical.go) so existing evidence packs remain verifiable.
type DeepEvalRecord struct {
	Status              string  `json:"status"`
	Model               string  `json:"model"`
	PromptTemplateVer   string  `json:"prompt_template_version"`
	PromptSHA256        string  `json:"prompt_sha256"`
	ConfidenceThreshold float64 `json:"confidence_threshold,omitempty"`
	ReportedConfidence  float64 `json:"reported_confidence,omitempty"`
	Decision            string  `json:"decision,omitempty"`
	Reasoning           string  `json:"reasoning,omitempty"`
	TokensIn            int     `json:"tokens_in,omitempty"`
	TokensOut           int     `json:"tokens_out,omitempty"`
	ElapsedMs           int64   `json:"elapsed_ms"`
	ErrClass            string  `json:"error_class,omitempty"`
	FailModeApplied     string  `json:"fail_mode_applied,omitempty"` // "closed" or "open"
	DowngradeApplied    bool    `json:"downgrade_applied,omitempty"` // true if the engine downgraded the decision due to deep eval
	// FailClosedTriggered records that Gemma's failure WOULD have caused
	// a downgrade-to-DENY under fail-closed semantics, regardless of
	// whether the final decision changed (e.g. it was already DENY).
	// Lets auditors track Gemma reliability separately from outcome.
	FailClosedTriggered bool `json:"fail_closed_triggered,omitempty"`
	// Temperature used in the Gemma call, recorded for reproducibility.
	Temperature float64 `json:"temperature,omitempty"`
}

// ContextSnapshotData is the structured context stored in the trace.
type ContextSnapshotData struct {
	CustomerTier          string  `json:"customer_tier,omitempty"`
	CumulativeAmount      float64 `json:"cumulative_amount,omitempty"`
	ActionsInSession      int     `json:"actions_in_session,omitempty"`
	Rolling24hTotal       float64 `json:"rolling_24h_total,omitempty"`
	Rolling24hCount       int     `json:"rolling_24h_count,omitempty"`
	BudgetRemaining       float64 `json:"budget_remaining,omitempty"`
	BudgetUsedToday       float64 `json:"budget_used_today,omitempty"`
	ContentRisk           string  `json:"content_risk,omitempty"`
	ContentClassifierTier string  `json:"content_classifier_tier,omitempty"`
	CounterAgentRisk      string  `json:"counter_agent_risk,omitempty"`
}

// RuleResult records the outcome of evaluating a single rule.
type RuleResult struct {
	RuleID        string   `json:"rule_id"`
	RuleName      string   `json:"rule_name"`
	PolicyID      string   `json:"policy_id"`
	PolicyVersion int      `json:"policy_version,omitempty"`
	Matched       bool     `json:"matched"`
	Effect        Effect   `json:"effect"`
	Severity      string   `json:"severity,omitempty"`
	Citation      Citation `json:"citation"`
	Details       string   `json:"details,omitempty"`
}

// EvaluationResult is the output of the policy engine.
type EvaluationResult struct {
	Decision        Decision     `json:"decision"`
	ActionTaken     ActionTaken  `json:"action_taken"`
	DecisionReason  string       `json:"decision_reason,omitempty"`
	EffectiveMode   PolicyMode   `json:"effective_mode"`
	PoliciesMatched int          `json:"policies_matched"`
	RulesEvaluated  int          `json:"rules_evaluated"`
	RulesTriggered  int          `json:"rules_triggered"`
	RuleResults     []RuleResult `json:"rule_results"`
	// AppliedRuleResults and AppliedPrimaryCitation explain the action that
	// controls execution. PrimaryCitation explains the aggregate raw Decision,
	// which can be stricter because of shadow telemetry.
	AppliedRuleResults     []RuleResult `json:"applied_rule_results,omitempty"`
	PrimaryCitation        *Citation    `json:"primary_citation,omitempty"`
	AppliedPrimaryCitation *Citation    `json:"applied_primary_citation,omitempty"`
	IsNearMiss             bool         `json:"is_near_miss"`
	SuggestedResponse      string       `json:"suggested_response,omitempty"`
	// JudgeEvaluations records every llm_classify judge call the evaluation
	// made, whether or not its rule matched. Audit writers copy it into
	// DecisionTrace.JudgeEvaluations. It is not part of the evaluate API
	// response (that schema is closed); the audit record is where it lives.
	JudgeEvaluations []JudgeRecord `json:"-"`
	// EvaluationDurationMs is the wall time of the evaluation, judge calls
	// included. Audit writers copy it into DecisionTrace. Not on the wire.
	EvaluationDurationMs float64 `json:"-"`
}
