//! ActionEnvelope fixed-type schema table, field lookup, and Go zero-value comparison helpers.

use super::{nf, NodeTree};
use crate::domain::Value;
use crate::format::*;
use crate::hash::format_go_float;
use crate::yaml_load::parse_go_float;

#[derive(Clone, Copy)]
pub(super) enum DfltKind {
    None,
    EmptyStr,
    Zero,
}

#[derive(Clone, Copy)]
pub(super) enum ZeroVal {
    Num,
    Str,
    Bool,
}

impl ZeroVal {
    pub(super) fn as_text(self) -> &'static str {
        match self {
            ZeroVal::Num => "0",
            ZeroVal::Str => "",
            ZeroVal::Bool => "false",
        }
    }

    pub(super) fn as_num(self) -> Option<f64> {
        matches!(self, ZeroVal::Num).then_some(0.0)
    }

    pub(super) fn to_value(self) -> Value {
        match self {
            ZeroVal::Num => Value::Float(0.0),
            ZeroVal::Str => Value::String(String::new()),
            ZeroVal::Bool => Value::Bool(false),
        }
    }
}

pub(super) type EnvelopeFieldSpec = (Vec<(&'static str, u32)>, u32, u32, DfltKind);

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Float,
    Whole,
    Bool,
    TextList,
    NumList,
}

use Kind::*;

// Exact NodeTree insertion order for every fixed-type ActionEnvelope field
// (leaving `parameters`, `parameters_redacted`, and `context.agent_supplied` untyped).
// Tuple: (json_key, kind, exposed_under_canonical_name).
const ROOT_FIELDS: &[(&str, Kind, bool)] = &[
    ("envelope_id", Text, false),
    ("timestamp", Text, false),
    ("agent_id", Text, false),
    ("session_id", Text, false),
    ("org_id", Text, false),
    ("agent_version", Text, true),
    ("framework", Text, true),
    ("turn_number", Whole, true),
    ("department", Text, true),
    ("tool_name", Text, false),
    ("tool_server", Text, true),
    ("tool_group", Text, false),
    ("integration_type", Text, false),
    ("proxy_version", Text, false),
    ("tls_verified", Bool, false),
    ("cwd", Text, false),
];

const INTEGRITY_FIELDS: &[(&str, Kind)] = &[("hash", Text), ("signed_by", Text)];

const VERIFIED_FIELDS: &[(&str, Kind, bool)] = &[
    ("customer_tier", Text, true),
    ("customer_account_age_days", Whole, true),
    ("customer_lifetime_value", Float, true),
    ("customer_order_count", Whole, true),
    ("order_total", Float, true),
    ("order_age_days", Whole, true),
    ("order_currency", Text, true),
    ("customer_id", Text, true),
    ("order_id", Text, true),
    ("order_item_count", Whole, true),
    ("product_category", Text, true),
    ("product_category_avg_price", Float, true),
    ("return_request_reason", Text, true),
    ("return_request_status", Text, true),
    ("economic_value_impact", Float, true),
    ("rolling_24h_total", Float, true),
    ("rolling_24h_count", Whole, true),
    ("rolling_7d_total", Float, true),
    ("rolling_7d_count", Whole, true),
    ("content_risk", Text, true),
    ("content_classifier_tier", Text, true),
    ("counter_agent_risk", Text, true),
    ("counter_agent_reasoning", Text, false), // exposed only as counter_agent.reasoning
    ("content_categories", TextList, true),
    ("counter_agent_categories", TextList, true),
];

const BUDGET_FIELDS: &[(&str, Kind)] = &[
    ("total_limit", Float),
    ("used_today", Float),
    ("remaining", Float),
    ("transactions_today", Whole),
];

const VELOCITY_FIELDS: &[(&str, Kind)] = &[
    ("monetary_count_1h", Whole),
    ("monetary_sum_1h", Float),
    ("monetary_count_24h", Whole),
    ("monetary_sum_24h", Float),
    ("token_count_1h", Whole),
    ("token_count_24h", Whole),
    ("llm_cost_usd_1h", Float),
    ("llm_cost_usd_24h", Float),
];

const JUSTIFICATION_FIELDS: &[(&str, Kind)] = &[
    ("reason_code", Text),
    ("verified", Bool),
    ("verification_source", Text),
    ("verification_details", Text),
];

const SESSION_FIELDS: &[(&str, Kind, bool)] = &[
    ("cumulative_amount", Float, true),
    ("actions_in_session", Whole, true),
    ("escalations_in_session", Whole, true),
    ("denied_in_session", Whole, true),
    ("tool_sequence", TextList, false),
    ("amount_trajectory", NumList, false),
];

/// Short alias names accepted in 0.8.1 policies for `context.verified.*` fields.
const VERIFIED_ALIASES: &[(&str, &str)] = &[
    ("content.risk_level", "content_risk"),
    ("content.categories", "content_categories"),
    ("counter_agent.risk", "counter_agent_risk"),
    ("counter_agent.categories", "counter_agent_categories"),
    ("counter_agent.reasoning", "counter_agent_reasoning"),
];

fn field_path(
    prefix: &[(&'static str, u32)],
    key: &'static str,
    kind: Kind,
) -> Vec<(&'static str, u32)> {
    let mut path = prefix.to_vec();
    match kind {
        Text => path.push((key, nf(TG_N_FOLD, TG_T_TEXT))),
        Float | Whole => path.push((key, nf(TG_N_FOLD, TG_T_NUMBER))),
        Bool => path.push((key, nf(TG_N_FOLD, TG_T_BOOL))),
        TextList => {
            path.push((key, nf(TG_N_FOLD, TG_T_LIST)));
            path.push(("", nf(TG_N_EACH, TG_T_TEXT)));
        }
        NumList => {
            path.push((key, nf(TG_N_FOLD, TG_T_LIST)));
            path.push(("", nf(TG_N_EACH, TG_T_NUMBER)));
        }
    }
    path
}

fn spec_for(
    prefix: &[(&'static str, u32)],
    key: &'static str,
    kind: Kind,
    is_ptr_struct: bool,
) -> EnvelopeFieldSpec {
    let (transform, arg) = match kind {
        Whole => (TG_X_WHOLE, 0),
        TextList => (TG_X_JOIN, u32::from(b',')),
        _ => (TG_X_NONE, 0),
    };
    let dflt = if is_ptr_struct {
        DfltKind::None
    } else {
        match kind {
            Text | TextList => DfltKind::EmptyStr,
            Float | Whole => DfltKind::Zero,
            Bool | NumList => DfltKind::None,
        }
    };
    (field_path(prefix, key, kind), transform, arg, dflt)
}

/// Registers type masks for fixed envelope fields,
/// leaving `parameters`, `parameters_redacted`, and `context.agent_supplied` untyped.
pub(super) fn bind_envelope_schema_types(tree: &mut NodeTree) {
    let o = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT);
    let nullable = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT | TG_T_NULL); // null forgets an earlier value
    for &(k, kind, _) in ROOT_FIELDS {
        tree.ensure_path(&field_path(&[], k, kind));
    }
    for &(k, kind) in INTEGRITY_FIELDS {
        tree.ensure_path(&field_path(&[("integrity", nullable)], k, kind));
    }
    for &(k, kind, _) in VERIFIED_FIELDS {
        tree.ensure_path(&field_path(&[("context", o), ("verified", o)], k, kind));
    }
    for &(parent, fields) in &[
        ("agent_budget", BUDGET_FIELDS),
        ("agent_velocity", VELOCITY_FIELDS),
        ("justification", JUSTIFICATION_FIELDS),
    ] {
        let p = [("context", o), ("verified", o), (parent, nullable)];
        for &(k, kind) in fields {
            tree.ensure_path(&field_path(&p, k, kind));
        }
    }
    for &(k, kind, _) in SESSION_FIELDS {
        tree.ensure_path(&field_path(
            &[("context", o), ("session_state", o)],
            k,
            kind,
        ));
    }
}

pub(crate) fn scalar(name: &str) -> bool {
    ROOT_FIELDS.iter().any(|(k, _, _)| *k == name)
        || name == "amount"
        || known_envelope_field(name)
            .is_some_and(|(path, _, _, _)| path.iter().all(|(k, _)| !k.is_empty()))
}

pub(crate) fn distinct(a: &Value, b: &Value) -> bool {
    match (value_as_go_num(a), value_as_go_num(b)) {
        (Some(x), Some(y)) => x != y,
        _ => go_format_value(a) != go_format_value(b),
    }
}

pub(crate) fn is_known_field_name(name: &str) -> bool {
    matches!(
        name,
        "" | "call.writes"
            | "call.shell_writes"
            | "call.file_targets"
            | "call.patch_files"
            | "call.cwd"
            | "tool_name"
            | "tool_group"
            | "agent_id"
            | "session_id"
            | "org_id"
            | "envelope_id"
            | "cwd"
            | "amount"
            | "reversibility"
            | "reversibility_risk"
    ) || [
        "parameters.",
        "context.agent_supplied.",
        "context.metadata.",
        "metadata.",
    ]
    .iter()
    .any(|s| name.starts_with(s) && name.len() > s.len())
        || known_envelope_field(name).is_some()
}

pub(super) fn known_envelope_field(name: &str) -> Option<EnvelopeFieldSpec> {
    let o = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT);
    let nullable = nf(TG_N_FOLD | TG_N_MERGE, TG_T_OBJECT | TG_T_NULL);
    if let Some(&(k, kind, _)) = ROOT_FIELDS.iter().find(|&&(k, _, exp)| exp && k == name) {
        return Some(spec_for(&[], k, kind, false));
    }
    if let Some(rest) = name.strip_prefix("context.verified.") {
        for &(parent, fields) in &[
            ("agent_budget", BUDGET_FIELDS),
            ("agent_velocity", VELOCITY_FIELDS),
            ("justification", JUSTIFICATION_FIELDS),
        ] {
            if let Some(sub) = rest.strip_prefix(parent).and_then(|s| s.strip_prefix('.')) {
                if let Some(&(k, kind)) = fields.iter().find(|&&(k, _)| k == sub) {
                    return Some(spec_for(
                        &[("context", o), ("verified", o), (parent, nullable)],
                        k,
                        kind,
                        true,
                    ));
                }
            }
        }
        if let Some(&(k, kind, _)) = VERIFIED_FIELDS
            .iter()
            .find(|&&(k, _, exp)| exp && k == rest)
        {
            return Some(spec_for(&[("context", o), ("verified", o)], k, kind, false));
        }
    }
    if let Some(&(_, target)) = VERIFIED_ALIASES.iter().find(|&&(a, _)| a == name) {
        if let Some(&(k, kind, _)) = VERIFIED_FIELDS.iter().find(|&&(k, _, _)| k == target) {
            return Some(spec_for(&[("context", o), ("verified", o)], k, kind, false));
        }
    }
    if let Some(rest) = name.strip_prefix("context.session_state.") {
        if let Some(&(k, kind, _)) = SESSION_FIELDS.iter().find(|&&(k, _, exp)| exp && k == rest) {
            return Some(spec_for(
                &[("context", o), ("session_state", o)],
                k,
                kind,
                false,
            ));
        }
    }
    None
}

/// Returns `(parent_key, zero_value)` for subfields of pointer structs in ActionEnvelope
/// (`agent_budget`, `agent_velocity`, `justification`), which exist with Go zero values
/// whenever their parent JSON object is non-null.
pub(super) fn ptr_struct_zero(name: &str) -> Option<(&'static str, ZeroVal)> {
    let rest = name.strip_prefix("context.verified.")?;
    for &(parent, fields) in &[
        ("agent_budget", BUDGET_FIELDS),
        ("agent_velocity", VELOCITY_FIELDS),
        ("justification", JUSTIFICATION_FIELDS),
    ] {
        if let Some(sub) = rest.strip_prefix(parent).and_then(|s| s.strip_prefix('.')) {
            let &(_, kind) = fields.iter().find(|&&(k, _)| k == sub)?;
            let zv = match kind {
                Float | Whole => ZeroVal::Num,
                Text => ZeroVal::Str,
                Bool => ZeroVal::Bool,
                TextList | NumList => return None,
            };
            return Some((parent, zv));
        }
    }
    None
}

pub(super) fn value_as_go_num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        Value::String(s) => parse_go_float(s),
        _ => None,
    }
}

pub(super) fn eval_eq_zero(z: ZeroVal, rhs: &Value) -> bool {
    if let (Some(a), Some(b)) = (z.as_num(), value_as_go_num(rhs)) {
        return a == b;
    }
    z.as_text() == go_format_value(rhs)
}

pub(super) fn eval_cmp_zero(z: ZeroVal, rhs: &Value, cmp: u32, negated: bool) -> bool {
    match cmp {
        TG_EQ => eval_eq_zero(z, rhs),
        TG_NE => !eval_eq_zero(z, rhs),
        TG_GT | TG_GE | TG_LT | TG_LE => {
            let (Some(a), Some(b)) = (z.as_num(), value_as_go_num(rhs)) else {
                return !negated;
            };
            // Match the engine even when the compiler folds a missing field to zero.
            if !a.is_finite() || !b.is_finite() {
                return !negated;
            }
            match cmp {
                TG_GT => a > b,
                TG_GE => a >= b,
                TG_LT => a < b,
                TG_LE => a <= b,
                _ => unreachable!(),
            }
        }
        _ => false,
    }
}

pub(super) fn go_format_value(v: &Value) -> String {
    match v {
        Value::Null => "<nil>".into(),
        Value::Bool(b) => if *b { "true" } else { "false" }.into(),
        Value::Int(n) => n.to_string(),
        Value::Float(f) => format_go_float(*f),
        Value::String(s) => s.clone(),
        Value::Array(xs) => format!(
            "[{}]",
            xs.iter().map(go_format_value).collect::<Vec<_>>().join(" ")
        ),
        Value::Object(m) => format!(
            "map[{}]",
            m.iter()
                .map(|(k, val)| format!("{k}:{}", go_format_value(val)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    }
}
