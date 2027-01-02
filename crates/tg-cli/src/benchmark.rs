//! `tg benchmark` command: run N synthetic evaluations and report p50/p95/p99/max microseconds.

use std::time::Instant;

use tg_engine::Mode;
use tg_policy::{parse_policy_str, PolicyMode};

use crate::common::failure;
use crate::flags::FlagSet;

#[derive(serde::Serialize)]
struct BenchOut {
    max_us: u64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    trials: usize,
}

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("benchmark").plugins().int(
        "trials",
        10_000,
        "Number of synthetic evaluations",
    );

    let parsed = match fs_spec.options(args) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let trials_raw = parsed.get_int("trials");
    if trials_raw < 0 {
        eprintln!("benchmark: -trials must be >= 0");
        return 2;
    }
    let trials = trials_raw as usize;

    let policy = parse_policy_str(
        r#"schema_version: 1
policy_id: bench-policy
name: bench
version: 1
scope: {tool_names: [issue_refund]}
rules:
  - rule_id: amount-cap
    name: Amount cap
    conditions: {field: amount, operator: gt, value: 500.0}
    effect: deny
    citation: {document_id: bench-doc, excerpt: "$500 cap"}
"#,
        "benchmark",
    )
    .expect("built-in benchmark policy");
    let policies = [policy];
    let plugins = match crate::common::plugins(&parsed, &policies) {
        Ok(p) => p,
        Err(e) => return failure("benchmark", 2, e),
    };
    let engine = match crate::common::open_engine(
        "benchmark",
        plugins,
        &policies,
        PolicyMode::Enforcement,
        false,
    ) {
        Ok(e) => e,
        Err(code) => return code,
    };

    let call = br#"{"envelope_id":"bench-env","agent_id":"bench-agent","session_id":"bench-sess","org_id":"bench-org","tool_name":"issue_refund","tool_group":"monetary_outflow","parameters":{"amount":200}}"#;

    let mut samples = Vec::with_capacity(trials);
    for _ in 0..trials {
        let t0 = Instant::now();
        let _ = engine.decide("envelope", call, Mode::Enforcement);
        samples.push(t0.elapsed().as_micros() as u64);
    }
    samples.sort_unstable();

    let out = BenchOut {
        max_us: samples.last().copied().unwrap_or(0),
        p50_us: percentile(&samples, 0.50),
        p95_us: percentile(&samples, 0.95),
        p99_us: percentile(&samples, 0.99),
        trials,
    };
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    0
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * p) as usize;
    sorted[idx]
}
