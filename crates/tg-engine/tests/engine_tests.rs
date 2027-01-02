use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use tg_engine::{ActionTaken, Decision, Engine, Mode};
use tg_policy::{compile, load_file, Settings};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn engine_open_and_decide_multithreaded() {
    let root = repo_root();
    let pol = load_file(&root.join("policies/refund_cap.yaml")).unwrap();
    let bytes = compile(&[pol], &[], &Settings::default(), true).unwrap();
    let engine = Arc::new(Engine::open(bytes).unwrap());

    let over = std::fs::read(root.join("examples/call_over_cap.json")).unwrap();
    let under = std::fs::read(root.join("examples/call_under_cap.json")).unwrap();

    let mut handles = Vec::new();
    for t in 0..4usize {
        let eng = Arc::clone(&engine);
        let over = over.clone();
        let under = under.clone();
        handles.push(thread::spawn(move || {
            for i in 0..20usize {
                if (t + i) % 2 == 0 {
                    let out = eng.decide("envelope", &over, Mode::Enforcement).unwrap();
                    assert_eq!(out.decision, Decision::Denied);
                    assert_eq!(out.action_taken, ActionTaken::Denied);
                    assert_eq!(out.policies_matched, 1);
                    assert_eq!(out.rules_triggered, 1);
                    assert!(out.blocked.is_none());
                } else {
                    let out = eng.decide("envelope", &under, Mode::Enforcement).unwrap();
                    assert_eq!(out.decision, Decision::Allowed);
                    assert_eq!(out.action_taken, ActionTaken::Allowed);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Invalid bytes rejected
    assert!(Engine::open(vec![0u8; 16]).is_err());
    // Unknown agent rejected
    assert!(engine
        .decide("no-such-agent", &under, Mode::Enforcement)
        .is_err());
    // Bad JSON rejected
    assert!(engine
        .decide("envelope", b"{bad", Mode::Enforcement)
        .is_err());
}

#[test]
fn decide_json_then_decide_does_not_read_dropped_buffer() {
    let pol = tg_policy::parse_policy_str(
        "schema_version: 1\npolicy_id: p\nname: p\nversion: 1\nstatus: approved\nmode: enforcement\nscope:\n  tool_names: [bash]\nrules:\n  - rule_id: r\n    effect: deny\n    conditions:\n      field: parameters.command\n      operator: contains\n      value: forbidden_secret\n",
        "p.yaml",
    )
    .unwrap();
    let bytes = compile(&[pol], &[], &Settings::default(), false).unwrap();
    let eng = Engine::open(bytes).unwrap();
    let (d1, d2, d3) = eng
        .with_read(
            "envelope",
            br#"{"tool_name":"bash","parameters":{"command":"safe_ok"}}"#,
            |_, active| {
                let first = {
                    let tmp =
                        br#"{"tool_name":"bash","parameters":{"command":"safe_placeholder"}}"#
                            .to_vec();
                    active
                        .decide_json(&tmp, Mode::Enforcement)
                        .unwrap()
                        .decision
                };
                // Spray freed heap slots with the denied token.
                let _spray: Vec<Vec<u8>> = (0..64)
                    .map(|_| {
                        br#"{"tool_name":"bash","parameters":{"command":"forbidden_secret"}}"#
                            .to_vec()
                    })
                    .collect();
                let second = active.decide(Mode::Enforcement).decision;
                // Also verify decide after a failed decide_json reloads original safely.
                assert!(active.decide_json(b"{bad", Mode::Enforcement).is_err());
                let third = active.decide(Mode::Enforcement).decision;
                (first, second, third)
            },
        )
        .unwrap();
    assert_eq!(d1, Decision::Allowed);
    assert_eq!(d2, Decision::Allowed);
    assert_eq!(d3, Decision::Allowed);
}

#[test]
fn a_damaged_byte_matches_alike_in_tables_and_programs() {
    let patterns = ["^a\\x{FFFD}{1,2}b$", "c0", "c1", "c2", "c3"];
    for (rules, quick) in [(1, false), (4, false), (5, false), (1, true), (5, true)] {
        let mut text = String::from("schema_version: 2\npolicy_id: p\nname: p\nversion: 1\nscope: {intentionally_global: true}\nrules:\n");
        for (i, pattern) in patterns.iter().take(rules).enumerate() {
            text += &format!("- {{rule_id: r{i}, name: r, rule_type: t, effect: deny, conditions: {{field: call.shell_writes, operator: regex, value: '{pattern}'}}}}\n");
        }
        let policy = tg_policy::parse_policy_str(&text, "p.yaml").unwrap();
        let bytes = compile(&[policy], &[], &Settings::default(), quick).unwrap();
        let engine = Engine::open(bytes).unwrap();
        for (name, want) in [
            (r"a\\x80b", Decision::Denied),
            (r"a\\xe2\\x80b", Decision::Denied),
            (r"a\\ufffdb", Decision::Denied),
            (r"a\\x80\\x80\\x80b", Decision::Allowed),
            ("ab", Decision::Allowed),
        ] {
            let call =
                format!(r#"{{"tool_name":"Bash","parameters":{{"command":"rm $'{name}'"}}}}"#);
            let out = engine
                .decide("envelope", call.as_bytes(), Mode::Enforcement)
                .unwrap();
            assert_eq!(out.decision, want, "{name}, {rules} rules, quick: {quick}");
        }
    }
}

#[test]
fn default_budget_comparisons_match_explicit_zero() {
    let omitted = br#"{"tool_name":"refund","context":{"verified":{"agent_budget":{}}}}"#;
    let explicit =
        br#"{"tool_name":"refund","context":{"verified":{"agent_budget":{"remaining":0}}}}"#;
    for limit in ["NaN", "Infinity", "-inf", "invalid", "500"] {
        let mut condition = format!(
            "{{field: context.verified.agent_budget.remaining, operator: gt, value: '{limit}'}}"
        );
        for depth in 0..3 {
            let yaml = format!(
                "schema_version: 2\npolicy_id: limit\nstatus: approved\nmode: enforcement\nrules:\n  - rule_id: cap\n    effect: deny\n    conditions: {condition}\n"
            );
            let policy = tg_policy::parse_policy_str(&yaml, "limit.yaml").unwrap();
            let bytes = compile(&[policy], &[], &Settings::default(), true).unwrap();
            let engine = Engine::open(bytes).unwrap();
            let expected = if limit == "500" && depth % 2 == 0 {
                ActionTaken::Allowed
            } else {
                ActionTaken::Denied
            };
            for input in [omitted.as_slice(), explicit.as_slice()] {
                let out = engine.decide("envelope", input, Mode::Enforcement).unwrap();
                assert_eq!(out.action_taken, expected, "{condition}");
            }
            condition = format!("{{not: {condition}}}");
        }
    }
}
