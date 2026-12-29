//! Static checks for policy files.

use std::collections::BTreeMap;

use crate::domain::{Condition, Finding, Policy, PolicyScope, Value};
use crate::lower;
use crate::pattern::{short, validate_go_regex};
use crate::yaml_load::validate_policy;

/// One lint finding formatted identically to 0.8.1 `tg lint` JSON output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintFinding {
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub suggest: String,
}

impl LintFinding {
    fn new(
        rule: impl Into<String>,
        severity: impl Into<String>,
        message: impl Into<String>,
        suggest: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            severity: severity.into(),
            message: message.into(),
            suggest: suggest.into(),
        }
    }
}

const KNOWN_OPERATORS: &[&str] = &[
    "eq",
    "neq",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "contains",
    "regex",
    "gt_field",
    "lt_field",
    "not_in",
    "not_contains",
    "starts_with",
    "ends_with",
    "exists",
];

const WRITABLE_TOOL_CATALOG: &[&str] = &[
    "write",
    "edit",
    "notebookedit",
    "bash",
    "shell",
    "run_command",
];

/// Runs the same lint checks used by `tg lint` across a slice of policies.
pub fn lint(policies: &[Policy]) -> Vec<Finding> {
    policies
        .iter()
        .flat_map(|p| {
            lint_policy(p).into_iter().map(|f| Finding {
                policy_id: p.policy_id.clone(),
                rule_id: f.rule,
                severity: f.severity,
                message: f.message,
            })
        })
        .collect()
}

/// Runs all 0.8.1 lint heuristics plus structural validation on one policy.
pub fn lint_policy(source: &Policy) -> Vec<LintFinding> {
    let mut out = Vec::new();
    let expanded;
    let p = if source.schema_version == 2 {
        if source.tests.is_empty() {
            out.push(LintFinding::new(
                "missing-tests",
                "note",
                format!("Policy {:?} has no tests.", source.policy_id),
                "Add tests with example calls and expected decisions.",
            ));
        }
        if let Ok((copy, used)) = crate::version2::prepare(source) {
            for (kind, name) in source
                .lists
                .keys()
                .map(|k| ("list", k))
                .chain(source.patterns.keys().map(|k| ("pattern", k)))
            {
                if !used.contains(name) {
                    out.push(LintFinding::new(
                        format!("unused-{kind}"),
                        "warn",
                        format!("No rule uses {kind} {name:?}."),
                        format!("Reference {name:?} in a rule or remove it."),
                    ));
                }
            }
            let mut seen = BTreeMap::new();
            for r in &copy.rules {
                let mut key = String::new();
                crate::hash::write_condition(&mut key, &r.conditions);
                if let Some(first) = seen.get(&key) {
                    out.push(LintFinding::new(
                        "duplicate-condition",
                        "warn",
                        format!(
                            "Rules {first:?} and {:?} have the same condition.",
                            r.rule_id
                        ),
                        "Check the effects and keep both rules only if needed.",
                    ));
                } else {
                    seen.insert(key, &r.rule_id);
                }
            }
            expanded = copy;
            &expanded
        } else {
            source
        }
    } else {
        source
    };

    // Heuristic 0: empty scope (policy-scope-leak).
    if p.scope.tool_names.is_empty()
        && p.scope.tool_groups.is_empty()
        && !p.scope.intentionally_global
    {
        out.push(LintFinding::new(
            "policy-scope-leak",
            "warn",
            "policy has empty scope (no tool_names and no tool_groups) \u{2014} it will evaluate on every tool call, including unrelated ones, raising the false-positive deny rate and per-call latency",
            "add scope.tool_names or scope.tool_groups to constrain which tools this policy guards, or declare scope.intentionally_global: true if evaluating on every call is the design (e.g. a floor policy)",
        ));
    }

    // Heuristic 0b: intentionally_global alongside a tool selector is a contradiction.
    if p.scope.intentionally_global
        && (!p.scope.tool_names.is_empty() || !p.scope.tool_groups.is_empty())
    {
        out.push(LintFinding::new(
            "global-scope-contradiction",
            "warn",
            "scope.intentionally_global is true but tool_names/tool_groups are also set \u{2014} the selectors gate matching, so the policy is NOT global and the declaration misdocuments it",
            "remove scope.intentionally_global, or remove the tool selectors if the policy is meant to evaluate on every call",
        ));
    }

    // Heuristic 1: narrow scope (tool_names without tool_groups).
    if !p.scope.tool_names.is_empty() && p.scope.tool_groups.is_empty() {
        out.push(LintFinding::new(
            "scope-no-tool-group",
            "warn",
            "policy scopes tool_names but no tool_groups; an attacker can pivot to a sibling tool in the same group and slip the rule",
            "add the relevant tool_groups: [...] alongside (or instead of) tool_names",
        ));
    }

    // Heuristic 2: structured amount threshold without a free-text semantic check.
    if p.rules.iter().any(|r| r.conditions.field == "amount")
        && !p
            .rules
            .iter()
            .any(|r| condition_checks_free_text(&r.conditions))
    {
        out.push(LintFinding::new(
            "amount-without-semantic-check",
            "warn",
            "rule gates on the structured amount field only; an agent can pass amount=100 with '$1000' written into reason and bypass the threshold",
            "add an explicit regex check on free-text fields, or keep enforceable values in structured fields only -- the deterministic engine never reads free text",
        ));
    }

    // Heuristic 3: rule with no citation.
    for r in &p.rules {
        if r.citation.document_id.is_empty() && r.citation.excerpt.is_empty() {
            out.push(LintFinding::new(
                "rule-missing-citation",
                "warn",
                format!("rule {:?} has no citation; auditors cannot trace it back to a source document", r.rule_id),
                "add citation: { document_id, excerpt } pointing to the SOP/regulation that motivates the rule",
            ));
        }
    }

    // Heuristic 4: duplicate rule_id within the policy.
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &p.rules {
        if !r.rule_id.is_empty() {
            *seen.entry(r.rule_id.as_str()).or_insert(0) += 1;
        }
    }
    for (id, n) in seen.into_iter().filter(|&(_, n)| n > 1) {
        out.push(LintFinding::new(
            "rule-id-collision",
            "error",
            format!("rule_id {id:?} appears {n} times in this policy; audit lookups and suggested-response resolution become ambiguous"),
            "rename one of the duplicates so every rule_id is unique within the policy",
        ));
    }

    // Keep the 0.8.1 order while walking each condition tree once.
    let mut unknown = Vec::new();
    let mut hazards = Vec::new();
    let is_v1 = p.schema_version == 1;
    for r in &p.rules {
        let rule_id = &r.rule_id;
        for c in r.conditions.nodes() {
            let op = c.operator.as_str();
            if let ("regex", Some(Value::String(pat))) = (op, &c.value) {
                if validate_go_regex(pat).is_err() {
                    out.push(LintFinding::new(
                        "invalid-regex-syntax", "error",
                        format!("rule {rule_id:?} has a regex pattern that does not compile: {}", short(pat)),
                        "fix the regex; the engine returns false on a bad pattern, so the rule will silently never match",
                    ));
                }
            } else if !op.is_empty()
                && !KNOWN_OPERATORS.contains(&op)
                && (is_v1 || !matches!(op, "inside" | "outside"))
            {
                unknown.push(LintFinding::new(
                    "unknown-operator", "error",
                    format!("rule {rule_id:?} uses operator {}, which the engine does not implement; the leaf will always evaluate to false", short(op)),
                    "use one of: eq, neq, gt, gte, lt, lte, in, contains, regex, gt_field, lt_field (see docs/creating-policies.md)",
                ));
            }
            lint_condition_hazards(rule_id, c, is_v1, &mut hazards);
        }
    }
    out.extend(unknown);

    // Heuristic 7: writable scope without self-protection.
    let admits = writable_tools_in_scope(&p.scope);
    if !admits.is_empty() && !policy_has_path_protection(p) {
        out.push(LintFinding::new(
            "writable-scope-no-self-protection",
            "warn",
            format!("policy grants write-capable tools ({}) but no rule uses path_classify to protect sensitive paths; a policy that can edit files should protect its own config \u{2014} add a path_classify deny rule or run tg-proxy/tg hook with -protect-paths", admits.join(", ")),
            "add a path_classify deny/escalate rule covering the policy dir + audit log, or run the proxy/hook with -protect-paths / -protect-self (unconditional, cannot be edited away by the agent)",
        ));
    }

    out.extend(hazards);
    out.extend(field_warnings(p));
    // Structural validation (engine load-time checks).
    if let Err(err) = validate_policy(source) {
        out.push(LintFinding::new(
            "structural-validation",
            "error",
            err.to_string(),
            "fix the condition shape; this policy will be rejected by tg-proxy at load time",
        ));
    }

    out
}

fn lint_condition_hazards(rule_id: &str, c: &Condition, is_v1: bool, out: &mut Vec<LintFinding>) {
    let has_comb = !c.and.is_empty() || !c.or.is_empty() || c.not.is_some();
    let has_leaf = !c.field.is_empty() && !c.operator.is_empty();
    let has_any_leaf = !c.field.is_empty() || !c.operator.is_empty() || c.value.is_some();
    if is_v1 && has_comb && has_any_leaf && !has_leaf {
        out.push(LintFinding::new(
            "mixed-condition-keys", "warn",
            format!("rule {rule_id:?} mixes and/or/not with field, operator, or value in one condition mapping"),
            "move field/operator/value into its own child condition",
        ));
    }
    let op = c.operator.as_str();
    match (op, &c.value) {
        ("regex", Some(Value::String(pat))) if is_v1 => {
            let msg = crate::version2::scan_pattern(pat, |_, _| Ok(()));
            if let Some(msg) = msg.err().filter(|m| m.to_string().starts_with("do not")) {
                out.push(LintFinding::new(
                    "ref-in-class-or-quote",
                    "warn",
                    format!("rule {rule_id:?}: {msg}"),
                    r"move the ${...} reference outside [...] or \Q...\E",
                ));
            }
        }
        ("in" | "not_in", Some(Value::Array(xs))) if xs.is_empty() => out.push(LintFinding::new(
            "empty-in-list",
            "warn",
            format!("rule {rule_id:?} uses operator {op:?} with an empty list"),
            "add at least one value or remove the rule",
        )),
        _ => {}
    }
    let mut equal = BTreeMap::new();
    for leaf in &c.and {
        if let ("eq", Some(value)) = (leaf.operator.as_str(), &leaf.value) {
            let field = &leaf.field;
            if crate::compile::scalar(field)
                && equal
                    .insert(field, value)
                    .is_some_and(|old| crate::compile::distinct(old, value))
            {
                out.push(LintFinding::new(
                    "contradictory-equality", "warn",
                    format!("rule {rule_id:?} requires different values of {field:?} in one and condition"),
                    "use in for alternatives",
                ));
            }
        }
    }
}

pub fn field_warnings(p: &Policy) -> Vec<LintFinding> {
    let mut out = Vec::new();
    for r in &p.rules {
        for c in r.conditions.nodes() {
            for (_, name) in c
                .referenced_fields()
                .into_iter()
                .filter(|(_, n)| !crate::compile::is_known_field_name(n))
            {
                let outcome = match (c.operator.as_str(), &c.value) {
                    ("not_in" | "not_contains" | "outside", _)
                    | ("exists", Some(Value::Bool(false))) => "matches a missing field",
                    ("not_exists", _) => "uses an unsupported operator",
                    _ => "cannot match a missing field",
                };
                out.push(LintFinding::new(
                    "unknown-field-prefix",
                    "warn",
                    format!(
                        "rule {:?} references unknown field {} and {outcome}",
                        r.rule_id,
                        short(name)
                    ),
                    "check the field name against the envelope schema",
                ));
            }
        }
    }
    out
}

fn condition_checks_free_text(c: &Condition) -> bool {
    c.nodes().any(|n| {
        n.shell_classify.is_some()
            || n.path_classify.is_some()
            || (!matches!(n.field.as_str(), "" | "amount")
                && match (n.operator.as_str(), &n.value) {
                    ("contains", _) => true,
                    ("regex", Some(Value::String(pat))) => validate_go_regex(pat).is_ok(),
                    _ => false,
                })
    })
}

fn writable_tools_in_scope(scope: &PolicyScope) -> Vec<&str> {
    if scope.tool_names.is_empty() && scope.tool_groups.is_empty() {
        return vec!["empty scope \u{2014} all tools"];
    }
    scope
        .tool_names
        .iter()
        .map(String::as_str)
        .filter(|n| WRITABLE_TOOL_CATALOG.contains(&lower(n.trim()).as_str()))
        .collect()
}

fn policy_has_path_protection(p: &Policy) -> bool {
    p.rules
        .iter()
        .filter(|r| r.effect == "deny" || r.effect == "escalate")
        .any(|r| {
            r.conditions.nodes().any(|c| {
                c.path_classify.is_some() || matches!(c.operator.as_str(), "inside" | "outside")
            })
        })
}
