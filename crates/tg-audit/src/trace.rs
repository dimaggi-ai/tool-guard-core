use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::time::Timestamp;

pub const DECISION_ALLOWED: &str = "allowed";
pub const DECISION_DENIED: &str = "denied";
pub const DECISION_ESCALATED: &str = "escalated";
pub const DECISION_FLAGGED: &str = "flagged";

pub const ACTION_ALLOWED: &str = "allowed";
pub const ACTION_DENIED: &str = "denied";
pub const ACTION_ESCALATED: &str = "escalated";
pub const ACTION_FLAGGED: &str = "flagged";
pub const ACTION_ALLOWED_SHADOW: &str = "allowed_shadow";

pub const MODE_SHADOW: &str = "shadow";
pub const MODE_ENFORCEMENT: &str = "enforcement";

pub const EFFECT_ALLOW: &str = "allow";
pub const EFFECT_FLAG: &str = "flag";
pub const EFFECT_ESCALATE: &str = "escalate";
pub const EFFECT_DENY: &str = "deny";

/// Links a rule to a clause in a source document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Citation {
    pub document_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub document_title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub section: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub page: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub line: i64,
    pub excerpt: String,
}

/// Outcome of evaluating a single rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleResult {
    pub rule_id: String,
    pub rule_name: String,
    pub policy_id: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub policy_version: i64,
    pub matched: bool,
    pub effect: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub severity: String,
    pub citation: Citation,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub details: String,
}

/// Wire-stable hybrid evaluation record.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeepEvalRecord {
    pub status: String,
    pub model: String,
    pub prompt_template_version: String,
    pub prompt_sha256: String,
    pub confidence_threshold: f64,
    pub reported_confidence: f64,
    pub decision: String,
    pub reasoning: String,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub elapsed_ms: i64,
    pub error_class: String,
    pub fail_mode_applied: String,
    pub downgrade_applied: bool,
    pub fail_closed_triggered: bool,
    pub temperature: f64,
}

/// Immutable, tamper-evident audit record for one evaluation.
#[derive(Debug, Clone, Default)]
pub struct Trace {
    // Identity
    pub trace_id: String,
    pub timestamp: Timestamp,
    pub org_id: String,
    pub envelope_id: String,

    // Snapshot of the envelope
    pub agent_id: String,
    pub agent_version: String,
    pub session_id: String,
    pub turn_number: i64,
    pub tool_name: String,
    pub tool_group: String,
    pub amount: f64,
    pub amount_parse_status: String,

    // Evaluation result
    pub decision: String,
    pub action_taken: String,
    pub decision_reason: String,
    pub mode: String,

    // Rule evaluation details
    pub policies_matched: i64,
    pub rules_evaluated: i64,
    pub rules_triggered: i64,
    pub rule_results: Option<Vec<RuleResult>>,
    pub applied_rule_results: Vec<RuleResult>,

    pub primary_citation: Option<Citation>,
    pub applied_primary_citation: Option<Citation>,

    pub suggested_response: String,

    pub is_near_miss: bool,

    // Escalation tracking
    pub escalation_id: Option<String>,
    pub escalated_to: String,
    pub escalated_at: Option<Timestamp>,
    pub resolved_at: Option<Timestamp>,
    pub resolution: String,

    // Integrity (hash chain)
    pub canonical_version: String,
    pub trace_hash: String,
    pub previous_trace_hash: String,
    pub signed_by: String,

    // Provenance
    pub engine_version: String,
    pub policy_set_hash: String,
    pub schema_version: String,

    // Redacted parameters (base64 in Go encoding/json)
    pub parameters_redacted: Option<Vec<u8>>,

    // Raw JSON context snapshot
    pub context_snapshot: Option<Box<RawValue>>,

    // Timing
    pub evaluation_duration_ms: f64,

    // Agent LLM usage
    pub agent_tokens_in: i64,
    pub agent_tokens_out: i64,
    pub agent_llm_cost_usd: f64,

    // Hybrid evaluation result
    pub deep_eval_result: Option<DeepEvalRecord>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
