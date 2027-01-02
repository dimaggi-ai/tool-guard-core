//! `/evaluate` handler: single-reader engine call (`tg_engine::Engine::with_read`),
//! depth validation, system-policy normalization, rate-limit/velocity, and audit trace.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{ser::SerializeMap, Serialize, Serializer};
use serde_json::value::RawValue;
use tg_audit::{
    Citation, DecisionReceipt, RuleResult, Timestamp, Trace, ACTION_ALLOWED, ACTION_ALLOWED_SHADOW,
    ACTION_DENIED, ACTION_ESCALATED, ACTION_FLAGGED, DECISION_DENIED,
};
use tg_engine::{Error as EngineError, Facts, Mode, Outcome, RuleOutcome};
use tg_policy::{Policy, PolicyMode};

use crate::http::{panic_message, percent_encode_path_segment, Request, Response, MAX_BODY_BYTES};
use crate::velocity::{append_velocity_block, VelocityEvalGuard, VelocityTotals};
use crate::Proxy;

const AMOUNT_PARSE_OK: &str = "ok";
const AMOUNT_PARSE_INVALID_FAIL_CLOSED: &str = "invalid_fail_closed";
const SYS_PROTECTED_FILES: &str = "tool-guard.protected-files";
const SYS_UNKNOWN_TOOLS: &str = "tool-guard.unknown-tools";

/// Stored copy of an `ActionEnvelope` returned to approvers on `/escalations/*`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ActionEnvelope {
    pub envelope_id: String,
    pub timestamp: Timestamp,
    pub agent_id: String,
    pub session_id: String,
    pub org_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub framework: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub turn_number: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub department: String,
    pub tool_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool_server: String,
    pub tool_group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Box<RawValue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters_redacted: Option<Box<RawValue>>,
    pub context: StoredContext,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub integration_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy_version: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<Box<RawValue>>,
}

/// One member of a stored context. Repeated records merge their members.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Member {
    Record(BTreeMap<String, Box<RawValue>>),
    Value(Box<RawValue>),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StoredContext {
    pub verified: BTreeMap<String, Member>,
    pub session_state: BTreeMap<String, Member>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_supplied: Option<Box<RawValue>>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

// The 202 response includes empty fields. A stored decision and a 200
// response omit them. Neither may expose the internal audit fields.
struct EvaluationResponse<'a> {
    trace: &'a Trace,
    status: u16,
    receipt: Option<&'a DecisionReceipt>,
}

pub fn serialize_decision<S: Serializer>(trace: &Trace, serializer: S) -> Result<S::Ok, S::Error> {
    EvaluationResponse {
        trace,
        status: 200,
        receipt: None,
    }
    .serialize(serializer)
}

impl Serialize for EvaluationResponse<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let t = self.trace;
        let escalated = self.status == 202;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("decision", &t.decision)?;
        map.serialize_entry("action_taken", &t.action_taken)?;
        if self.status != 200 || !t.decision_reason.is_empty() {
            map.serialize_entry("decision_reason", &t.decision_reason)?;
        }
        map.serialize_entry("effective_mode", &t.mode)?;
        if self.status == 200 || escalated {
            map.serialize_entry("policies_matched", &t.policies_matched)?;
            map.serialize_entry("rules_evaluated", &t.rules_evaluated)?;
            map.serialize_entry("rules_triggered", &t.rules_triggered)?;
            map.serialize_entry("rule_results", &t.rule_results)?;
            let applied = &t.applied_rule_results;
            if escalated || !applied.is_empty() {
                map.serialize_entry(
                    "applied_rule_results",
                    &(!applied.is_empty()).then_some(applied),
                )?;
            }
            if escalated || t.primary_citation.is_some() {
                map.serialize_entry("primary_citation", &t.primary_citation)?;
            }
            if escalated || t.applied_primary_citation.is_some() {
                map.serialize_entry("applied_primary_citation", &t.applied_primary_citation)?;
            }
            map.serialize_entry("is_near_miss", &t.is_near_miss)?;
            if escalated || !t.suggested_response.is_empty() {
                map.serialize_entry("suggested_response", &t.suggested_response)?;
            }
            if escalated {
                let id = &t.envelope_id;
                map.serialize_entry("envelope_id", id)?;
                map.serialize_entry("escalation_id", id)?;
                map.serialize_entry(
                    "poll_url",
                    &format!("/escalations/{}", percent_encode_path_segment(id)),
                )?;
            }
        }
        if let Some(receipt) = self.receipt {
            map.serialize_entry("decision_receipt", receipt)?;
        }
        map.end()
    }
}

#[derive(Debug, Default)]
pub(crate) struct EnvelopeMeta {
    pub(crate) timestamp: Timestamp,
    pub(crate) agent_version: String,
    pub(crate) turn_number: i64,
    pub(crate) has_caller_velocity: bool,
}

pub fn unique_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub fn validate_json_depth(body: &[u8], max_depth: usize) -> Result<(), String> {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for &b in body {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(format!(
                        "JSON nesting depth {depth} exceeds maximum {max_depth}"
                    ));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

// The engine already validated the JSON. Visit fields in input order to retain
// repeated context objects. IgnoredAny skips arbitrary numbers without rounding.
fn fields(
    mut bytes: &[u8],
    mut visit: impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let Some(object) = bytes.trim_ascii_start().strip_prefix(b"{") else {
        return Ok(());
    };
    bytes = object.trim_ascii_start();
    while bytes.first() != Some(&b'}') {
        let key = take_value(&mut bytes)?;
        bytes = bytes
            .trim_ascii_start()
            .strip_prefix(b":")
            .ok_or("expected colon")?
            .trim_ascii_start();
        let value = take_value(&mut bytes)?;
        visit(&decode_string(key), value)?;
        bytes = bytes.trim_ascii_start();
        let Some(next) = bytes.strip_prefix(b",") else {
            break;
        };
        bytes = next.trim_ascii_start();
    }
    Ok(())
}

fn take_value<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let mut stream =
        serde_json::Deserializer::from_slice(input).into_iter::<serde::de::IgnoredAny>();
    stream
        .next()
        .ok_or("missing value")?
        .map_err(|e| e.to_string())?;
    let (value, rest) = input.split_at(stream.byte_offset());
    *input = rest;
    Ok(value)
}

fn decode_string(raw: &[u8]) -> std::borrow::Cow<'_, str> {
    // A lone surrogate retains its literal spelling in proxy metadata.
    if raw.contains(&b'\\') {
        if let Ok(decoded) = serde_json::from_str::<String>(&String::from_utf8_lossy(raw)) {
            return decoded.into();
        }
    }
    String::from_utf8_lossy(&raw[1..raw.len() - 1])
}

pub(crate) fn scan_envelope_meta(body: &[u8]) -> Result<EnvelopeMeta, String> {
    let mut meta = EnvelopeMeta::default();
    fields(body, |key, value| {
        match fold_go_key(key).as_str() {
            "timestamp" if value != b"null" => {
                if !value.starts_with(b"\"") {
                    return Err("cannot unmarshal non-string into ActionEnvelope.timestamp".into());
                }
                meta.timestamp =
                    Timestamp::parse_rfc3339(&decode_string(value)).map_err(|e| e.to_string())?;
            }
            "agent_version" if value.starts_with(b"\"") => {
                meta.agent_version = decode_string(value).into_owned();
            }
            "turn_number" => {
                if let Some(n) = std::str::from_utf8(value).ok().and_then(|s| s.parse().ok()) {
                    meta.turn_number = n;
                }
            }
            "context" => fields(value, |key, verified| {
                if fold_go_key(key) != "verified" {
                    return Ok(());
                }
                fields(verified, |key, velocity| {
                    if fold_go_key(key) == "agent_velocity" {
                        match velocity.first() {
                            Some(b'n') => meta.has_caller_velocity = false,
                            Some(b'{') => meta.has_caller_velocity = true,
                            _ => {}
                        }
                    }
                    Ok(())
                })
            })?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(meta)
}

fn raw_json(bytes: &[u8]) -> Option<Box<RawValue>> {
    RawValue::from_string(String::from_utf8_lossy(bytes).into_owned()).ok()
}

fn fold_go_key(key: &str) -> String {
    let folded = key.to_ascii_lowercase();
    if folded.is_ascii() {
        folded
    } else {
        folded.replace('\u{212a}', "k").replace('\u{017f}', "s")
    }
}

/// Adds the members of one object. A null removes a record or a list and leaves any
/// other earlier value. Each byte is read once, however often a member repeats.
fn merge_members(members: &mut BTreeMap<String, Member>, raw: &[u8]) {
    let _ = fields(raw, |key, value| {
        let key = fold_go_key(key);
        let record = matches!(
            key.as_str(),
            "agent_velocity" | "agent_budget" | "justification"
        );
        let list = matches!(
            key.as_str(),
            "content_categories"
                | "counter_agent_categories"
                | "tool_sequence"
                | "amount_trajectory"
        );
        if value == b"null" {
            if record || list {
                members.remove(&key);
            }
        } else if record && value.starts_with(b"{") {
            let slot = members
                .entry(key)
                .or_insert_with(|| Member::Record(BTreeMap::new()));
            if !matches!(slot, Member::Record(_)) {
                *slot = Member::Record(BTreeMap::new());
            }
            if let Member::Record(record) = slot {
                let _ = fields(value, |key, value| {
                    if let Some(value) = (value != b"null").then(|| raw_json(value)).flatten() {
                        record.insert(fold_go_key(key), value);
                    }
                    Ok(())
                });
            }
        } else if let Some(value) = raw_json(value) {
            members.insert(key, Member::Value(value));
        }
        Ok(())
    });
}

pub(crate) fn build_stored_envelope(
    raw_body: &[u8],
    trace: &Trace,
    timestamp: Timestamp,
    injected_velocity: Option<VelocityTotals>,
) -> ActionEnvelope {
    let mut env = ActionEnvelope {
        envelope_id: trace.envelope_id.clone(),
        timestamp,
        agent_id: trace.agent_id.clone(),
        session_id: trace.session_id.clone(),
        org_id: trace.org_id.clone(),
        agent_version: trace.agent_version.clone(),
        turn_number: trace.turn_number,
        tool_name: trace.tool_name.clone(),
        tool_group: trace.tool_group.clone(),
        ..ActionEnvelope::default()
    };
    let _ = fields(raw_body, |key, v| {
        let str_if = || v.starts_with(b"\"").then(|| decode_string(v).into_owned());
        let raw_if = || (v != b"null").then(|| raw_json(v)).flatten();
        match fold_go_key(key).as_str() {
            "framework" => {
                if let Some(s) = str_if() {
                    env.framework = s;
                }
            }
            "department" => {
                if let Some(s) = str_if() {
                    env.department = s;
                }
            }
            "tool_server" => {
                if let Some(s) = str_if() {
                    env.tool_server = s;
                }
            }
            "integration_type" => {
                if let Some(s) = str_if() {
                    env.integration_type = s;
                }
            }
            "proxy_version" => {
                if let Some(s) = str_if() {
                    env.proxy_version = s;
                }
            }
            "tls_verified" if v == b"true" || v == b"false" => env.tls_verified = v == b"true",
            "parameters" => env.parameters = raw_if(),
            "parameters_redacted" => env.parameters_redacted = raw_if(),
            "integrity" => env.integrity = raw_if(),
            "context" => {
                let _ = fields(v, |ck, cv| {
                    match fold_go_key(ck).as_str() {
                        "verified" => merge_members(&mut env.context.verified, cv),
                        "session_state" => merge_members(&mut env.context.session_state, cv),
                        "agent_supplied" => {
                            env.context.agent_supplied =
                                (cv != b"null").then(|| raw_json(cv)).flatten()
                        }
                        _ => {}
                    }
                    Ok(())
                });
            }
            _ => {}
        }
        Ok(())
    });
    if let Some(vt) = injected_velocity {
        let vel = serde_json::json!({
            "monetary_count_1h": vt.count_1h, "monetary_sum_1h": vt.sum_1h,
            "monetary_count_24h": vt.count_24h, "monetary_sum_24h": vt.sum_24h,
            "token_count_1h": 0, "token_count_24h": 0, "llm_cost_usd_1h": 0, "llm_cost_usd_24h": 0,
        });
        if let Ok(rv) = serde_json::to_string(&vel).and_then(RawValue::from_string) {
            env.context
                .verified
                .insert("agent_velocity".into(), Member::Value(rv));
        }
    }
    let zero = RawValue::from_string("0".into()).unwrap();
    for k in [
        "cumulative_amount",
        "actions_in_session",
        "escalations_in_session",
        "denied_in_session",
    ] {
        env.context
            .session_state
            .entry(k.into())
            .or_insert_with(|| Member::Value(zero.clone()));
    }
    env
}

fn action_proceeds(action: &str) -> bool {
    matches!(
        action,
        ACTION_ALLOWED | ACTION_ALLOWED_SHADOW | ACTION_FLAGGED
    )
}

fn apply_operational_deny(result: &mut Trace, reason: String) {
    result.decision = DECISION_DENIED.to_string();
    result.action_taken = ACTION_DENIED.to_string();
    result.decision_reason = reason;
    result.applied_rule_results.clear();
    result.primary_citation = None;
    result.applied_primary_citation = None;
    result.suggested_response.clear();
}

pub fn recover_evaluation<F: FnOnce() -> Result<T, String>, T>(f: F) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(payload) => Err(format!("engine panic: {}", panic_message(payload))),
    }
}

fn apply_outcome(trace: &mut Trace, outcome: Outcome, req_mode: PolicyMode) -> Option<String> {
    let mut unknown_tool_hit = false;
    let (mut sys_seen, mut sys_eval, mut sys_trig) = ([false, false], 0usize, 0usize);
    let mut user_rules = Vec::with_capacity(outcome.rule_results.len());
    let mut applied_rules = Vec::new();
    let (mut primary, mut applied_primary) = (None, None);

    for (idx, r) in outcome.rule_results.into_iter().enumerate() {
        if r.policy_id == SYS_PROTECTED_FILES || r.policy_id == SYS_UNKNOWN_TOOLS {
            let slot = usize::from(r.policy_id == SYS_UNKNOWN_TOOLS);
            sys_seen[slot] = true;
            sys_eval += 1;
            if r.matched {
                sys_trig += 1;
                if slot == 0 {
                    return Some(if r.excerpt.is_empty() {
                        "protected path write denied".to_string()
                    } else {
                        r.excerpt
                    });
                }
                unknown_tool_hit = true;
            }
            continue;
        }
        let applied = r.applied;
        let rr = rule_outcome_to_audit(r);
        if outcome.primary_index == Some(idx) {
            primary = Some(rr.citation.clone());
        }
        if outcome.applied_primary_index == Some(idx) {
            applied_primary = Some(rr.citation.clone());
        }
        if applied {
            applied_rules.push(rr.clone());
        }
        user_rules.push(rr);
    }

    let sys_pols = usize::from(sys_seen[0]) + usize::from(sys_seen[1]);
    // System policies enforce with TG_POL_SYSTEM, which can mask a shadow-only user evaluation.
    // Recompute effective_mode from user rules when unknown-tools enforced without an enforcing user match.
    let effective_mode = if unknown_tool_hit && applied_rules.is_empty() {
        if req_mode == PolicyMode::Shadow || user_rules.iter().any(|rr| rr.matched) {
            "shadow"
        } else {
            "enforcement"
        }
    } else {
        outcome.effective_mode.as_str()
    };
    trace.decision = outcome.decision.as_str().into();
    trace.action_taken = outcome.action_taken.as_str().into();
    trace.decision_reason = outcome.reason;
    trace.mode = effective_mode.into();
    trace.policies_matched = (outcome.policies_matched as usize).saturating_sub(sys_pols) as i64;
    trace.rules_evaluated = (outcome.rules_evaluated as usize).saturating_sub(sys_eval) as i64;
    trace.rules_triggered = (outcome.rules_triggered as usize).saturating_sub(sys_trig) as i64;
    trace.rule_results = (!user_rules.is_empty()).then_some(user_rules);
    trace.applied_rule_results = applied_rules;
    trace.primary_citation = primary;
    trace.applied_primary_citation = applied_primary;
    trace.is_near_miss = outcome.is_near_miss;
    trace.suggested_response = outcome.suggested_response;
    if unknown_tool_hit {
        let reason = format!(
            "tool_name {:?} is not declared in scope.tool_names of any loaded enforcement policy (--unknown-tools-deny)",
            trace.tool_name
        );
        apply_operational_deny(trace, reason);
    }
    None
}

fn rule_outcome_to_audit(r: RuleOutcome) -> RuleResult {
    let severity = r
        .log_mid
        .split_once("\"severity\":")
        .and_then(|(_, value)| {
            serde_json::Deserializer::from_str(value)
                .into_iter::<String>()
                .next()
                .and_then(Result::ok)
        })
        .unwrap_or_default();
    RuleResult {
        rule_id: r.rule_id,
        rule_name: r.rule_name,
        policy_id: r.policy_id,
        policy_version: r.policy_version as i64,
        matched: r.matched,
        effect: r.effect.as_str().to_string(),
        severity,
        citation: serde_json::from_str::<Citation>(&r.citation_json).unwrap_or_default(),
        details: if r.matched { r.detail } else { String::new() },
    }
}

pub fn timeout_from_matched_rules(result: &Trace, policies: &[Policy]) -> i64 {
    for rr in result.rule_results.iter().flatten() {
        if !rr.matched || rr.effect != "escalate" {
            continue;
        }
        for pol in policies.iter().filter(|p| {
            p.policy_id == rr.policy_id
                && p.version == rr.policy_version
                && p.mode != PolicyMode::Shadow
        }) {
            if let Some(rule) = pol.rules.iter().find(|r| {
                r.rule_id == rr.rule_id
                    && r.effect == "escalate"
                    && r.effect_config.timeout_minutes > 0
            }) {
                return rule.effect_config.timeout_minutes;
            }
        }
    }
    0
}

fn base_trace(facts: Facts, meta: EnvelopeMeta) -> Trace {
    Trace {
        timestamp: meta.timestamp.to_utc(),
        org_id: facts.org,
        envelope_id: facts.envelope,
        agent_id: facts.agent,
        agent_version: meta.agent_version,
        session_id: facts.session,
        turn_number: meta.turn_number,
        tool_name: facts.tool,
        tool_group: facts.group,
        amount: facts.amount,
        amount_parse_status: if facts.amount_ok {
            AMOUNT_PARSE_OK
        } else {
            AMOUNT_PARSE_INVALID_FAIL_CLOSED
        }
        .to_string(),
        ..Trace::default()
    }
}

struct VelocityState {
    guard: VelocityEvalGuard,
    amount: f64,
    now: Timestamp,
    injected: Option<VelocityTotals>,
}

impl Proxy {
    pub fn handle_evaluate(&self, req: &Request) -> Response {
        struct EvalGuard<'a>(&'a Proxy);
        impl Drop for EvalGuard<'_> {
            fn drop(&mut self) {
                self.0.metrics.eval_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        let _guard = EvalGuard(self);

        if req.body_too_large {
            return Response::err_json(413, "read body: http: request body too large");
        }
        if let Err(err) = validate_json_depth(&req.body, self.cfg.max_envelope_depth) {
            return Response::err_json(400, format!("envelope rejected: {err}"));
        }

        let snap = self.snapshot.load();
        let read_stage = snap
            .engine
            .with_read("envelope", &req.body, |mut facts, active| {
                let mut meta = scan_envelope_meta(&req.body)
                    .map_err(|err| Response::err_json(400, format!("decode envelope: {err}")))?;
                if facts.envelope.is_empty() {
                    facts.envelope = format!("env-{}", unique_nanos());
                }
                if meta.timestamp.is_zero() {
                    meta.timestamp = Timestamp::now_utc();
                }
                let timestamp = meta.timestamp;
                if let Some(rl) = &self.rate_limit {
                    let key = self.cfg.rate_limit_key_by.value(&facts);
                    if !rl.allow(key) {
                        let reason = format!(
                            "rate limit exceeded for {}={key:?}",
                            self.cfg.rate_limit_key_by.as_str()
                        );
                        return Err(self.boundary_deny(
                            base_trace(facts, meta),
                            429,
                            reason,
                            self.cfg.default_mode,
                            &snap.policy_set_hash,
                        ));
                    }
                }
                let mode = match req.query_param("mode").as_deref() {
                    None | Some("") => self.cfg.default_mode,
                    Some(value) => PolicyMode::parse(value).ok_or_else(|| {
                        Response::err_json(400, "unknown mode (must be shadow|enforcement)")
                    })?,
                };

                let vel = if let Some(vt) = &self.velocity {
                    let guard = match vt.acquire_eval(self.cfg.velocity_key_by.value(&facts)) {
                        Ok(guard) => guard,
                        Err(reason) => {
                            return Err(self.boundary_deny(
                                base_trace(facts, meta),
                                429,
                                reason.into(),
                                mode,
                                &snap.policy_set_hash,
                            ))
                        }
                    };
                    let now = Timestamp::now_utc();
                    let has_amount = facts.amount_ok && facts.amount > 0.0;
                    let amount = if has_amount { facts.amount } else { 0.0 };
                    let injected = (!meta.has_caller_velocity).then(|| {
                        let (s1, c1, s24, c24) =
                            guard.window.aggregate(now.unix_secs(), now.subsec_nanos());
                        let count = i64::from(has_amount);
                        VelocityTotals {
                            sum_1h: s1 + amount,
                            count_1h: c1 + count,
                            sum_24h: s24 + amount,
                            count_24h: c24 + count,
                        }
                    });
                    Some(VelocityState {
                        guard,
                        amount,
                        now,
                        injected,
                    })
                } else {
                    None
                };
                let mut trace = base_trace(facts, meta);
                if snap.policies.is_empty() && self.cfg.fail_closed {
                    return Err(self.boundary_deny(
                        trace,
                        503,
                        "no policies loaded; fail-closed engaged".into(),
                        mode,
                        &snap.policy_set_hash,
                    ));
                }

                let eng_mode = match mode {
                    PolicyMode::Shadow => Mode::Shadow,
                    PolicyMode::Enforcement => Mode::Enforcement,
                };
                let augmented = vel
                    .as_ref()
                    .and_then(|v| v.injected)
                    .map(|totals| append_velocity_block(&req.body, totals));
                if augmented.as_ref().is_some_and(|b| b.len() > MAX_BODY_BYTES) {
                    return Err(Response::err_json(
                        413,
                        "read body: envelope exceeds 1 MiB limit after adding velocity tracking",
                    ));
                }
                let eval_start = std::time::Instant::now();
                let result = recover_evaluation(|| {
                    let outcome = match augmented.as_deref() {
                        Some(buf) => active
                            .decide_json(buf, eng_mode)
                            .map_err(|e| e.to_string())?,
                        None => active.decide(eng_mode),
                    };
                    if let Some(b) = outcome.blocked {
                        return Err(format!("engine blocked: {b}"));
                    }
                    Ok(apply_outcome(&mut trace, outcome, mode))
                });
                trace.evaluation_duration_ms = eval_start.elapsed().as_secs_f64() * 1000.0;
                match result {
                    Ok(None) => Ok((trace, timestamp, vel)),
                    Ok(Some(reason)) => {
                        Err(self.boundary_deny(trace, 403, reason, mode, &snap.policy_set_hash))
                    }
                    Err(err) => {
                        Err(self.boundary_deny(trace, 500, err, mode, &snap.policy_set_hash))
                    }
                }
            });

        let (mut trace, timestamp, vel) = match read_stage {
            Ok(Ok(call)) => call,
            Ok(Err(response)) => return response,
            Err(EngineError::InvalidJson(e)) => {
                return Response::err_json(400, format!("decode envelope: {e}"))
            }
            Err(EngineError::InputTooLarge(e)) => {
                return Response::err_json(413, format!("read body: {e}"))
            }
            Err(e) => {
                let trace = Trace {
                    envelope_id: format!("env-{}", unique_nanos()),
                    amount_parse_status: AMOUNT_PARSE_OK.into(),
                    ..Trace::default()
                };
                return self.boundary_deny(
                    trace,
                    500,
                    e.to_string(),
                    self.cfg.default_mode,
                    &snap.policy_set_hash,
                );
            }
        };
        trace.trace_id = format!("trc-{}", unique_nanos());
        let provenance = self.stamp_trace_provenance(&mut trace, &snap.policy_set_hash);
        let mut escalation_reservation = None;
        if trace.action_taken == ACTION_ESCALATED {
            let rule_t = timeout_from_matched_rules(&trace, &snap.policies);
            let timeout_min = if rule_t > 0 {
                rule_t
            } else {
                self.cfg.escalation_default_timeout_min
            };
            let injected = vel.as_ref().and_then(|v| v.injected);
            let stored_env = build_stored_envelope(&req.body, &trace, timestamp, injected);
            escalation_reservation = self.escalations.reserve(stored_env, &trace, timeout_min);
            if escalation_reservation.is_none() {
                apply_operational_deny(&mut trace, "escalation could not be registered (envelope_id collision or pending-store at cap); downgraded to deny".into());
            }
        }

        let append = provenance.and_then(|()| {
            self.audit
                .append(&mut trace, escalation_reservation.is_some())
        });
        let mut receipt = None;
        match append {
            Ok(()) => {
                receipt = self.receipt_for_appended_trace(&trace);
                if let Some(ref res) = escalation_reservation {
                    if !self.escalations.publish_reserved(res) {
                        eprintln!(
                            "tg-proxy: audited escalation {:?} could not be published",
                            trace.envelope_id
                        );
                        apply_operational_deny(
                            &mut trace,
                            "audited escalation could not be published; downgraded to deny".into(),
                        );
                        receipt = None;
                    }
                }
            }
            Err(err) => {
                eprintln!("tg-proxy: append audit trace: {err}");
                self.metrics
                    .audit_failure_count
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(ref res) = escalation_reservation {
                    self.escalations.discard_reserved(res);
                    apply_operational_deny(&mut trace, "escalation audit append failed; hidden reservation discarded and action downgraded to deny".into());
                    if !err.poisoned && self.audit.append(&mut trace, true).is_ok() {
                        receipt = self.receipt_for_appended_trace(&trace);
                    }
                } else if self.cfg.fail_closed && action_proceeds(&trace.action_taken) {
                    apply_operational_deny(&mut trace, "applied action would proceed but audit append failed; downgraded to deny (--fail-closed=true)".into());
                    if !err.poisoned {
                        let _ = self.audit.append(&mut trace, false);
                    }
                }
            }
        }

        let counter = match trace.action_taken.as_str() {
            ACTION_ALLOWED | ACTION_ALLOWED_SHADOW => Some(&self.metrics.allow_count),
            ACTION_DENIED => Some(&self.metrics.deny_count),
            ACTION_ESCALATED => Some(&self.metrics.escalate_count),
            ACTION_FLAGGED => Some(&self.metrics.flag_count),
            _ => None,
        };
        if let Some(count) = counter {
            count.fetch_add(1, Ordering::Relaxed);
        }

        if let Some(ref v) = vel {
            if v.amount > 0.0 && action_proceeds(&trace.action_taken) {
                v.guard
                    .window
                    .record(v.now.unix_secs(), v.now.subsec_nanos(), v.amount);
            }
        }

        let status = if trace.action_taken == ACTION_ESCALATED {
            202
        } else {
            200
        };
        evaluation_response(&trace, status, receipt.as_ref())
    }

    fn boundary_deny(
        &self,
        mut trace: Trace,
        status: u16,
        reason: String,
        mode: PolicyMode,
        hash: &str,
    ) -> Response {
        trace.trace_id = format!("trc-{}", unique_nanos());
        trace.timestamp = Timestamp::now_utc();
        trace.decision = DECISION_DENIED.into();
        trace.action_taken = ACTION_DENIED.into();
        trace.mode = mode.as_str().into();
        trace.decision_reason = if status == 500 {
            format!("policy evaluator error; failing closed (unconditional \u{2014} see safeEvaluate): {reason}")
        } else {
            reason
        };
        let receipt = self
            .append_logged(&mut trace, hash, false, "emitBoundaryDeny")
            .ok()
            .and_then(|()| self.receipt_for_appended_trace(&trace));
        if matches!(status, 500 | 503) {
            self.metrics
                .fail_closed_count
                .fetch_add(1, Ordering::Relaxed);
        }
        self.metrics.deny_count.fetch_add(1, Ordering::Relaxed);

        evaluation_response(&trace, status, receipt.as_ref())
    }
}

pub fn evaluation_response(
    trace: &Trace,
    status: u16,
    receipt: Option<&DecisionReceipt>,
) -> Response {
    Response::json_value(
        status,
        &EvaluationResponse {
            trace,
            status,
            receipt,
        },
    )
}
