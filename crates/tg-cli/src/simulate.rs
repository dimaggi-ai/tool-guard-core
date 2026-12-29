//! `tg simulate` command: batch dry-run of a policy set over a JSONL stream of calls.

use std::collections::BTreeMap;

use tg_engine::{ActionTaken, Decision};

use crate::common::Input;
use crate::flags::FlagSet;

#[derive(serde::Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct RuleKey {
    policy_id: String,
    policy_version: u32,
    rule_id: String,
}

impl RuleKey {
    fn label(&self) -> String {
        format!(
            "{}@v{}/{}",
            self.policy_id, self.policy_version, self.rule_id
        )
    }
}

#[derive(serde::Serialize)]
struct RuleFire {
    #[serde(flatten)]
    key: RuleKey,
    fires: usize,
    effect: &'static str,
}

#[derive(Default, serde::Serialize)]
struct Summary {
    actions: BTreeMap<&'static str, usize>,
    decisions: BTreeMap<&'static str, usize>,
    #[serde(skip_serializing_if = "str::is_empty")]
    first_parse_error: String,
    malformed: usize,
    policies: usize,
    rule_fires: Vec<RuleFire>,
    total: usize,
}

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("simulate")
        .string(
            "calls",
            "",
            "JSONL file of ActionEnvelopes, one per line (\"-\" reads stdin)",
        )
        .string("mode", "enforcement", "shadow | enforcement")
        .bool("json", false, "emit the summary as JSON instead of a table")
        .int(
            "examples",
            3,
            "show up to N example envelope_ids per non-allow decision (table mode)",
        )
        .bool(
            "fail-on-deny",
            false,
            "fail on an empty or malformed corpus, or exit 3 if any applied action is denied",
        );

    let input = match Input::parse("simulate", fs_spec, args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let as_json = input.flags.get_bool("json");
    let examples_n = input.flags.get_int("examples").max(0) as usize;
    let fail_on_deny = input.flags.get_bool("fail-on-deny");

    let mut report = Summary {
        policies: input.policies.len(),
        ..Summary::default()
    };
    let mut fires = BTreeMap::new();
    let mut examples: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();

    let calls = input.calls("simulate", |line_no, facts, call| {
        let res = call.decide(input.mode);
        report.total += 1;
        let d_str = res.decision.as_str();
        let a_str = res.action_taken.as_str();
        *report.decisions.entry(d_str).or_insert(0) += 1;
        *report.actions.entry(a_str).or_insert(0) += 1;

        if res.decision != Decision::Allowed {
            let ex_list = examples.entry(d_str).or_default();
            if ex_list.len() < examples_n {
                ex_list.push(if facts.envelope.is_empty() {
                    format!("line:{line_no}")
                } else {
                    facts.envelope
                });
            }
        }

        for rr in &res.rule_results {
            if rr.matched {
                let key = RuleKey {
                    policy_id: rr.policy_id.clone(),
                    policy_version: rr.policy_version,
                    rule_id: rr.rule_id.clone(),
                };
                let row = fires.entry(key).or_insert((0, rr.effect.as_str()));
                row.0 += 1;
                row.1 = rr.effect.as_str();
            }
        }
        Ok(())
    });
    (report.malformed, report.first_parse_error) = match calls {
        Ok(v) => v,
        Err(code) => return code,
    };
    report.rule_fires = fires
        .into_iter()
        .map(|(key, (fires, effect))| RuleFire { key, fires, effect })
        .collect();
    // JSON breaks ties by numeric version, the table by the displayed label.
    report.rule_fires.sort_by(|a, b| {
        b.fires.cmp(&a.fires).then_with(|| {
            if as_json {
                a.key.cmp(&b.key)
            } else {
                a.key.label().cmp(&b.key.label())
            }
        })
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print_table(&report, &examples);
    }
    if fail_on_deny {
        if report.malformed > 0 || report.total == 0 {
            return 1;
        }
        if report.actions.contains_key(ActionTaken::Denied.as_str()) {
            return 3;
        }
    }
    0
}

fn print_table(report: &Summary, examples: &BTreeMap<&str, Vec<String>>) {
    let Summary {
        policies: policy_count,
        total,
        malformed,
        first_parse_error: first_err,
        actions,
        decisions,
        rule_fires,
    } = report;
    let pct = |n: usize| {
        if *total > 0 {
            100.0 * n as f64 / *total as f64
        } else {
            0.0
        }
    };
    let sep = "\u{2500}".repeat(48);
    print!("Tool Guard simulate \u{2014} {policy_count} policies, {total} calls");
    if *malformed > 0 {
        print!(", {malformed} malformed (skipped)");
    }
    println!();
    println!("{sep}");
    println!("  rule decisions (what policy logic concluded):");
    for d in ["allowed", "flagged", "escalated", "denied"] {
        let n = decisions.get(d).copied().unwrap_or(0);
        let pct = pct(n);
        println!("  {d:<10} {n:>6}  {pct:>5.1}%");
        if let Some(ex) = examples.get(d).filter(|ex| !ex.is_empty()) {
            println!("             e.g. {}", ex.join(", "));
        }
    }
    println!("{sep}");
    println!("  applied actions (what would execute):");
    for a in [
        "allowed",
        "allowed_shadow",
        "flagged",
        "escalated",
        "denied",
    ] {
        let n = actions.get(a).copied().unwrap_or(0);
        let pct = pct(n);
        println!("  {a:<14} {n:>6}  {pct:>5.1}%");
    }
    if !rule_fires.is_empty() {
        println!("{sep}");
        println!("  rule fires (by policy_id@version/rule_id):");
        for row in rule_fires {
            println!(
                "    {:<40} {:>6}  [{}]",
                row.key.label(),
                row.fires,
                row.effect
            );
        }
    }
    if !first_err.is_empty() {
        println!("{sep}");
        println!("  first parse error: {first_err}");
    }
}
