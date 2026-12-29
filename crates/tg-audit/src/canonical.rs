use sha2::{Digest, Sha256};

use crate::base64;
use crate::error::Error;
use crate::go_json::{write_go_json_f64, write_go_json_string};
use crate::trace::{Citation, DeepEvalRecord, RuleResult, Trace};

pub const CANONICAL_VERSION_V1: &str = "v1";
pub const CANONICAL_VERSION_V2: &str = "v2";
/// Schema version stamped on newly written records.
pub const CANONICAL_TRACE_VERSION: &str = CANONICAL_VERSION_V2;

/// Largest JSONL decision-trace record accepted by the streaming verifier (4 MiB).
pub const MAX_TRACE_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Scanner headroom covering LF and CRLF line terminators.
pub const MAX_TRACE_RECORD_SCAN_BYTES: usize = MAX_TRACE_RECORD_BYTES + 2;

/// Maps an absent `_canonical_v` to v1 so pre-v2 audit logs stay verifiable.
pub(crate) fn effective_canonical_version(trace: &Trace) -> &str {
    if trace.canonical_version.is_empty() {
        CANONICAL_VERSION_V1
    } else {
        trace.canonical_version.as_str()
    }
}

fn validate_policy_set_hash(value: &str) -> Result<(), Error> {
    let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if valid {
        Ok(())
    } else {
        Err(Error::Provenance(
            "policy_set_hash must use sha256:<64 lowercase hex> format".into(),
        ))
    }
}

/// Stamps v2 provenance fields before hashing, matching audit.StampProvenance.
pub fn stamp_provenance(
    trace: &mut Trace,
    engine_version: &str,
    policy_set_hash: &str,
) -> Result<(), Error> {
    let ev = engine_version.trim();
    if ev.is_empty() {
        return Err(Error::Provenance(
            "stamp provenance: engine version is empty".to_string(),
        ));
    }
    validate_policy_set_hash(policy_set_hash)
        .map_err(|e| Error::Provenance(format!("stamp provenance: {e}")))?;
    trace.engine_version = ev.to_string();
    trace.policy_set_hash = policy_set_hash.to_string();
    trace.canonical_version = CANONICAL_TRACE_VERSION.to_string();
    trace.schema_version = CANONICAL_TRACE_VERSION.to_string();
    Ok(())
}

fn validate_trace_provenance(trace: &Trace) -> Result<(), Error> {
    if trace.engine_version.trim().is_empty() {
        return Err(Error::Canonical(format!(
            "canonical {CANONICAL_TRACE_VERSION} trace requires engine_version"
        )));
    }
    validate_policy_set_hash(&trace.policy_set_hash)
        .map_err(|e| Error::Canonical(format!("canonical {CANONICAL_TRACE_VERSION} trace: {e}")))
}

/// Converts the amount to cents for v1 records.
fn amount_cents_canonical(amount: f64) -> i64 {
    if amount.is_nan() {
        return -1;
    }
    if amount.is_infinite() {
        return if amount.is_sign_positive() {
            i64::MAX
        } else {
            i64::MIN
        };
    }
    go_f64_to_i64((amount * 100.0).round())
}

/// Mirrors Go's x86-64 `int64(f)` conversion for finite and out-of-range floats.
fn go_f64_to_i64(f: f64) -> i64 {
    if !f.is_finite() || f >= 9_223_372_036_854_775_808.0 || f < -9_223_372_036_854_775_808.0 {
        // CVTTSD2SI returns 0x8000_0000_0000_0000 (i64::MIN) on x86-64 for overflow/NaN.
        return i64::MIN;
    }
    f as i64
}

/// Returns the canonical JSON bytes used to hash a v1 or v2 trace.
pub fn canonical(trace: &Trace) -> Result<Vec<u8>, Error> {
    encode_canonical(trace, &trace.trace_hash)
}

fn encode_canonical(trace: &Trace, hash: &str) -> Result<Vec<u8>, Error> {
    let version = effective_canonical_version(trace);
    match version {
        CANONICAL_VERSION_V1 => {
            if !trace.applied_rule_results.is_empty()
                || trace.applied_primary_citation.is_some()
                || !trace.amount_parse_status.is_empty()
                || !trace.engine_version.is_empty()
                || !trace.policy_set_hash.is_empty()
                || !trace.schema_version.is_empty()
            {
                return Err(Error::Canonical(
                    "v1 trace contains v2-only provenance fields".to_string(),
                ));
            }
            Encoder::new(Format::V1).record(trace, hash)
        }
        CANONICAL_VERSION_V2 => {
            if trace.schema_version != CANONICAL_VERSION_V2 {
                return Err(Error::Canonical(format!(
                    "canonical v2 trace requires schema_version {CANONICAL_VERSION_V2:?}"
                )));
            }
            validate_trace_provenance(trace)?;
            Encoder::new(Format::V2).record(trace, hash)
        }
        other => Err(Error::Canonical(format!(
            "unsupported canonical trace version {other:?}"
        ))),
    }
}

/// Computes `sha256(canonical(trace with trace_hash=""))`, matching ComputeCanonicalTraceHash.
pub fn trace_hash(trace: &Trace) -> Result<String, Error> {
    Ok(sha256_prefixed(&encode_canonical(trace, "")?))
}

/// Recomputes and compares trace.trace_hash, matching VerifyCanonicalTraceHash.
pub fn verify_trace_hash(trace: &Trace) -> Result<bool, Error> {
    let computed = trace_hash(trace)?;
    Ok(trace.trace_hash == computed)
}

/// Serializes one wire JSONL trace record and enforces MAX_TRACE_RECORD_BYTES.
pub fn marshal_record(trace: &Trace) -> Result<Vec<u8>, Error> {
    let raw = Encoder::new(Format::Wire).record(trace, &trace.trace_hash)?;
    if raw.len() > MAX_TRACE_RECORD_BYTES {
        return Err(Error::RecordTooLarge {
            size: raw.len(),
            max: MAX_TRACE_RECORD_BYTES,
        });
    }
    Ok(raw)
}

pub fn sha256_prefixed(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in digest.iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// The wire format omits empty optional fields and escapes HTML. Both
// canonical formats include defaults and sign a subset of the wire fields.
#[derive(Clone, Copy, PartialEq)]
enum Format {
    Wire,
    V1,
    V2,
}

struct Encoder {
    out: Vec<u8>,
    format: Format,
}

impl Encoder {
    fn new(format: Format) -> Self {
        Self {
            out: Vec::with_capacity(1024),
            format,
        }
    }

    fn key(&mut self, key: &str) {
        if self.out.last() != Some(&b'{') {
            self.out.push(b',');
        }
        self.out.push(b'"');
        self.out.extend_from_slice(key.as_bytes());
        self.out.extend_from_slice(b"\":");
    }

    fn text(&mut self, key: &str, value: &str) {
        self.key(key);
        write_go_json_string(&mut self.out, value, self.format == Format::Wire);
    }

    fn optional_text(&mut self, key: &str, value: &str) {
        if self.format != Format::Wire || !value.is_empty() {
            self.text(key, value);
        }
    }

    fn integer(&mut self, key: &str, value: i64) {
        self.key(key);
        self.out.extend_from_slice(value.to_string().as_bytes());
    }

    fn optional_integer(&mut self, key: &str, value: i64) {
        if self.format != Format::Wire || value != 0 {
            self.integer(key, value);
        }
    }

    fn number(&mut self, key: &str, value: f64) -> Result<(), Error> {
        self.key(key);
        write_go_json_f64(&mut self.out, value)
    }

    fn boolean(&mut self, key: &str, value: bool) {
        self.key(key);
        self.out
            .extend_from_slice(if value { b"true" } else { b"false" });
    }

    fn record(mut self, t: &Trace, hash: &str) -> Result<Vec<u8>, Error> {
        let wire = self.format == Format::Wire;
        self.out.push(b'{');
        if !wire {
            self.text("_canonical_v", effective_canonical_version(t));
        }
        self.text("trace_id", &t.trace_id);
        let timestamp = if wire {
            t.timestamp
        } else {
            t.timestamp.to_utc()
        };
        self.text("timestamp", &timestamp.format_rfc3339());
        self.text("org_id", &t.org_id);
        self.text("envelope_id", &t.envelope_id);
        self.text("agent_id", &t.agent_id);
        self.optional_text("agent_version", &t.agent_version);
        self.text("session_id", &t.session_id);
        self.optional_integer("turn_number", t.turn_number);
        self.text("tool_name", &t.tool_name);
        self.text("tool_group", &t.tool_group);
        match self.format {
            Format::Wire => self.number("amount", t.amount)?,
            Format::V1 => self.integer("amount_cents", amount_cents_canonical(t.amount)),
            Format::V2 => {
                self.key("amount_bits");
                self.out
                    .extend_from_slice(t.amount.to_bits().to_string().as_bytes());
            }
        }
        if self.format != Format::V1 {
            self.optional_text("amount_parse_status", &t.amount_parse_status);
        }
        self.text("decision", &t.decision);
        self.text("action_taken", &t.action_taken);
        self.optional_text("decision_reason", &t.decision_reason);
        self.text("mode", &t.mode);
        self.integer("policies_matched", t.policies_matched);
        self.integer("rules_evaluated", t.rules_evaluated);
        self.integer("rules_triggered", t.rules_triggered);

        self.key("rule_results");
        match t.rule_results.as_deref() {
            None if wire => self.out.extend_from_slice(b"null"),
            rules => self.rules(rules.unwrap_or_default()),
        }
        if self.format != Format::V1 {
            if !wire || !t.applied_rule_results.is_empty() {
                self.key("applied_rule_results");
                self.rules(&t.applied_rule_results);
            }
            self.citation("primary_citation", t.primary_citation.as_ref());
            self.citation(
                "applied_primary_citation",
                t.applied_primary_citation.as_ref(),
            );
            self.optional_text("suggested_response", &t.suggested_response);
        }
        self.boolean("is_near_miss", t.is_near_miss);
        if wire {
            if let Some(id) = &t.escalation_id {
                self.text("escalation_id", id);
            }
        }
        self.optional_text("escalated_to", &t.escalated_to);
        if wire {
            if let Some(ts) = t.escalated_at {
                self.text("escalated_at", &ts.format_rfc3339());
            }
            if let Some(ts) = t.resolved_at {
                self.text("resolved_at", &ts.format_rfc3339());
            }
            self.optional_text("resolution", &t.resolution);
            self.optional_text("_canonical_v", &t.canonical_version);
        }
        self.text("trace_hash", hash);
        self.optional_text("previous_trace_hash", &t.previous_trace_hash);
        self.optional_text("signed_by", &t.signed_by);
        if wire {
            self.provenance(t);
            if let Some(bytes) = &t.parameters_redacted {
                self.optional_text("parameters_redacted", &base64::encode(bytes));
            }
            if let Some(raw) = &t.context_snapshot {
                self.key("context_snapshot");
                self.out.extend_from_slice(raw.get().trim().as_bytes());
            }
            self.number("evaluation_duration_ms", t.evaluation_duration_ms)?;
            self.optional_integer("agent_tokens_in", t.agent_tokens_in);
            self.optional_integer("agent_tokens_out", t.agent_tokens_out);
            if t.agent_llm_cost_usd != 0.0 {
                self.number("agent_llm_cost_usd", t.agent_llm_cost_usd)?;
            }
        } else {
            let micros = go_f64_to_i64(t.evaluation_duration_ms * 1000.0 + 0.5);
            self.integer("evaluation_duration_micros", micros);
        }
        if let Some(d) = &t.deep_eval_result {
            self.key(if wire {
                "deep_eval_result"
            } else {
                "deep_eval"
            });
            self.deep_eval(d)?;
        } else if !wire {
            self.key("deep_eval");
            self.out.extend_from_slice(b"null");
        }
        if self.format == Format::V2 {
            self.provenance(t);
        }
        self.out.push(b'}');
        Ok(self.out)
    }

    fn provenance(&mut self, t: &Trace) {
        self.optional_text("engine_version", &t.engine_version);
        self.optional_text("policy_set_hash", &t.policy_set_hash);
        self.optional_text("schema_version", &t.schema_version);
    }

    fn rules(&mut self, rules: &[RuleResult]) {
        self.out.push(b'[');
        if self.format == Format::V1 {
            let mut sorted: Vec<_> = rules.iter().collect();
            sorted.sort_by_key(|r| (&r.rule_id, &r.policy_id));
            for r in sorted {
                self.rule(r);
            }
        } else {
            for r in rules {
                self.rule(r);
            }
        }
        self.out.push(b']');
    }

    fn rule(&mut self, r: &RuleResult) {
        if self.out.last() != Some(&b'[') {
            self.out.push(b',');
        }
        self.out.push(b'{');
        self.text("rule_id", &r.rule_id);
        self.text("rule_name", &r.rule_name);
        self.text("policy_id", &r.policy_id);
        self.optional_integer("policy_version", r.policy_version);
        self.boolean("matched", r.matched);
        self.text("effect", &r.effect);
        self.optional_text("severity", &r.severity);
        if self.format != Format::V1 {
            self.citation("citation", Some(&r.citation));
            self.optional_text("details", &r.details);
        }
        self.out.push(b'}');
    }

    fn citation(&mut self, key: &str, citation: Option<&Citation>) {
        let Some(c) = citation else {
            if self.format == Format::V2 {
                self.key(key);
                self.out.extend_from_slice(b"null");
            }
            return;
        };
        self.key(key);
        self.out.push(b'{');
        self.text("document_id", &c.document_id);
        self.optional_text("document_title", &c.document_title);
        self.optional_text("section", &c.section);
        self.optional_integer("page", c.page);
        self.optional_integer("line", c.line);
        self.text("excerpt", &c.excerpt);
        self.out.push(b'}');
    }

    fn deep_eval(&mut self, d: &DeepEvalRecord) -> Result<(), Error> {
        let wire = self.format == Format::Wire;
        self.out.push(b'{');
        self.text("status", &d.status);
        self.text("model", &d.model);
        self.text("prompt_template_version", &d.prompt_template_version);
        self.text("prompt_sha256", &d.prompt_sha256);
        if wire {
            if d.confidence_threshold != 0.0 {
                self.number("confidence_threshold", d.confidence_threshold)?;
            }
            if d.reported_confidence != 0.0 {
                self.number("reported_confidence", d.reported_confidence)?;
            }
        } else {
            let bp = |x: f64| go_f64_to_i64(x * 10_000.0 + 0.5);
            self.integer("confidence_threshold_bp", bp(d.confidence_threshold));
            self.integer("reported_confidence_bp", bp(d.reported_confidence));
        }
        self.optional_text("decision", &d.decision);
        self.optional_text("reasoning", &d.reasoning);
        self.optional_integer("tokens_in", d.tokens_in);
        self.optional_integer("tokens_out", d.tokens_out);
        self.integer("elapsed_ms", d.elapsed_ms);
        self.optional_text("error_class", &d.error_class);
        self.optional_text("fail_mode_applied", &d.fail_mode_applied);
        if !wire || d.downgrade_applied {
            self.boolean("downgrade_applied", d.downgrade_applied);
        }
        if self.format == Format::V2 || wire && d.fail_closed_triggered {
            self.boolean("fail_closed_triggered", d.fail_closed_triggered);
        }
        if self.format == Format::V2 {
            let micros = go_f64_to_i64((d.temperature * 1_000_000.0).round());
            self.integer("temperature_micros", micros);
        } else if wire && d.temperature != 0.0 {
            self.number("temperature", d.temperature)?;
        }
        self.out.push(b'}');
        Ok(())
    }
}
