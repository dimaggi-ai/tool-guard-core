//! `tg coverage` command: measure what fraction of tool calls are governed by any policy.

use std::collections::{BTreeMap, BTreeSet};

use tg_audit::go_json::write_go_json_f64;
use tg_engine::Mode;

use crate::common::Input;
use crate::flags::FlagSet;

#[derive(serde::Serialize)]
struct ToolStat {
    #[serde(rename = "calls")]
    total: usize,
    governed: usize,
    policies: BTreeSet<String>,
    tool: String,
}

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("coverage")
        .string(
            "calls",
            "",
            "JSONL of ActionEnvelopes or DecisionTraces, one per line (\"-\" reads stdin)",
        )
        .bool("json", false, "emit the report as JSON instead of a table")
        .float(
            "min-coverage",
            -1.0,
            "exit 3 if governed coverage is below this percent (e.g. 80); -1 disables",
        )
        .int(
            "top-gaps",
            10,
            "show up to N most-frequent ungoverned tools",
        );

    let input = match Input::parse("coverage", fs_spec, args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let as_json = input.flags.get_bool("json");
    let min_coverage = input.flags.get_float("min-coverage");
    let top_gaps = input.flags.get_int("top-gaps").max(0) as usize;

    let mut stats: BTreeMap<String, ToolStat> = BTreeMap::new();
    let mut total = 0usize;
    let mut governed = 0usize;
    let calls = input.calls("coverage", |_, facts, call| {
        total += 1;
        let id_env = serde_json::json!({
            "agent_id": facts.agent,
            "org_id": facts.org,
            "tool_name": facts.tool,
            "tool_group": facts.group,
        });
        let id_bytes = serde_json::to_vec(&id_env).unwrap();

        let mut matched_ids: BTreeSet<String> = BTreeSet::new();
        if let Ok(outcome) = call.decide_json(&id_bytes, Mode::Enforcement) {
            for rr in &outcome.rule_results {
                matched_ids.insert(rr.policy_id.clone());
            }
        }

        let st = stats.entry(facts.tool.clone()).or_insert_with(|| ToolStat {
            tool: facts.tool,
            total: 0,
            governed: 0,
            policies: BTreeSet::new(),
        });
        st.total += 1;
        if !matched_ids.is_empty() {
            governed += 1;
            st.governed += 1;
            st.policies.extend(matched_ids);
        }
        Ok(())
    });
    let (malformed, _) = match calls {
        Ok(v) => v,
        Err(code) => return code,
    };

    let pct = if total > 0 {
        100.0 * (governed as f64) / (total as f64)
    } else {
        0.0
    };

    let rows = sorted_stats(&stats);
    let policies = input.policies.len();
    if as_json {
        // Keep the exact Go number text, field order and HTML escaping.
        let mut number = Vec::new();
        let _ = write_go_json_f64(&mut number, pct);
        let coverage_pct = String::from_utf8(number).unwrap();
        #[derive(serde::Serialize)]
        struct Report<'a> {
            coverage_pct: &'a serde_json::value::RawValue,
            governed: usize,
            malformed: usize,
            policies: usize,
            tools: Vec<&'a ToolStat>,
            total: usize,
            ungoverned: usize,
        }
        let report = Report {
            coverage_pct: serde_json::from_str(&coverage_pct).unwrap(),
            governed,
            malformed,
            policies,
            tools: rows,
            total,
            ungoverned: total - governed,
        };
        let json = serde_json::to_string_pretty(&report).unwrap();
        let escaped = json
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
        println!("{escaped}");
    } else {
        print_table(policies, total, governed, malformed, pct, rows, top_gaps);
    }

    if min_coverage >= 0.0 && pct < min_coverage {
        return 3;
    }
    0
}

fn sorted_stats(stats: &BTreeMap<String, ToolStat>) -> Vec<&ToolStat> {
    let mut rows: Vec<&ToolStat> = stats.values().collect();
    rows.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.tool.cmp(&b.tool)));
    rows
}

fn print_table(
    policy_count: usize,
    total: usize,
    governed: usize,
    malformed: usize,
    pct: f64,
    rows: Vec<&ToolStat>,
    top_gaps: usize,
) {
    let sep = "\u{2500}".repeat(56);
    print!("Tool Guard coverage \u{2014} {policy_count} policies, {total} tool calls");
    if malformed > 0 {
        print!(", {malformed} malformed (skipped)");
    }
    println!();
    let ungov_pct = if total > 0 { 100.0 - pct } else { 0.0 };
    println!("{sep}");
    println!("  GOVERNED   {governed:>6}  {pct:>5.1}%");
    println!("  ungoverned {:>6}  {ungov_pct:>5.1}%", total - governed);
    println!("{sep}");
    println!("  per tool (calls \u{00b7} governed? \u{00b7} policies):");
    for s in &rows {
        let plist: Vec<&str> = s.policies.iter().map(String::as_str).collect();
        let (mark, detail) = if s.governed == s.total && s.total > 0 {
            ("\u{2713}".to_string(), plist.join(", "))
        } else if s.governed > 0 {
            (format!("~ {}/{}", s.governed, s.total), plist.join(", "))
        } else {
            ("\u{2717} UNGOVERNED".to_string(), String::new())
        };
        println!("    {:<16} {:>6}  {:<12} {}", s.tool, s.total, mark, detail);
    }

    let gaps: Vec<&&ToolStat> = rows.iter().filter(|s| s.governed == 0).collect();
    if !gaps.is_empty() {
        println!("{sep}");
        println!("  coverage gaps (ungoverned tools, most frequent first):");
        for (i, s) in gaps.iter().enumerate() {
            if i >= top_gaps {
                println!("    \u{2026} and {} more", gaps.len() - top_gaps);
                break;
            }
            println!(
                "    {:<16} {:>6} calls with no governing policy",
                s.tool, s.total
            );
        }
    }
}
