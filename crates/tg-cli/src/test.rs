//! Run a policy's examples in isolation. Never run plug-ins in this command.
use std::path::Path;

use serde_json::json;
use tg_engine::{Decision, Engine, Mode};
use tg_policy::{compile, parse_policy_str, validate_policy, Condition, PolicyMode, PolicyStatus};

use crate::common::settings;
use crate::install::diagnostic;

pub struct TestResult {
    pub name: String,
    pub ok: bool,
    pub message: String,
}

pub fn check(path: &Path, source: &str) -> Result<(tg_policy::Policy, Vec<TestResult>), String> {
    let file = path.display().to_string();
    let report = |e: tg_policy::Error| {
        let msg = e.to_string();
        if msg.starts_with(&format!("{file}:")) {
            msg
        } else {
            diagnostic(path, source, msg)
        }
    };
    let policy = parse_policy_str(source, &file).map_err(report)?;
    for warning in tg_policy::lint::field_warnings(&policy) {
        eprintln!("{file}: warning: {}", warning.message);
    }
    validate_policy(&policy).map_err(report)?;
    let results = if policy.tests.is_empty() {
        Vec::new()
    } else {
        run_policy(path, source, policy.clone())?
    };
    Ok((policy, results))
}

fn run_file(path: &Path) -> Result<Vec<TestResult>, String> {
    let source = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    check(path, &source).map(|(_, r)| r)
}

fn run_policy(
    path: &Path,
    source: &str,
    mut policy: tg_policy::Policy,
) -> Result<Vec<TestResult>, String> {
    policy.mode = PolicyMode::Enforcement;
    policy.status = PolicyStatus::Approved;
    let mut assumed = Vec::new();
    for rule in &mut policy.rules {
        if crate::common::references(&rule.conditions, None) {
            if rule.is_enabled() {
                assumed.push(rule.rule_id.clone())
            }
            // Replace the whole rule condition. The compiler emits TRUE for an empty tree.
            rule.conditions = Condition::default();
        }
    }
    let note = if assumed.is_empty() {
        String::new()
    } else {
        format!(
            ". Plug-ins were not run. Assumed matching rules in scope: {}",
            assumed.join(", ")
        )
    };
    let cases = std::mem::take(&mut policy.tests);
    let context = |e: String| diagnostic(path, source, e);
    let bytes = compile(
        std::slice::from_ref(&policy),
        &[],
        &settings(PolicyMode::Enforcement),
        false,
    )
    .map_err(|e| context(e.to_string()))?;
    let engine = Engine::open(bytes).map_err(|e| context(e.to_string()))?;
    let mut results = Vec::with_capacity(cases.len());
    for (i, test) in cases.into_iter().enumerate() {
        let name = if test.name.is_empty() {
            format!("test {}", i + 1)
        } else {
            test.name
        };
        let agent = if test.agent.is_empty() {
            "envelope"
        } else {
            &test.agent
        };
        let call = match test.call.as_str() {
            Some(cmd) => {
                json!({"tool_name":"bash","tool_group":"shell","parameters":{"command":cmd}})
            }
            None => test.call,
        };
        let mut hits = Vec::new();
        let mut actual = String::new();
        match engine.decide(agent, call.to_string().as_bytes(), Mode::Enforcement) {
            Err(e) => actual = format!("error: {e}"),
            Ok(outcome) => {
                if let Some(reason) = outcome.blocked {
                    actual = format!("blocked: {reason}")
                } else {
                    actual.push_str(match outcome.decision {
                        Decision::Allowed => "allow",
                        Decision::Flagged => "flag",
                        Decision::Escalated => "ask",
                        Decision::Denied => "deny",
                    });
                }
                hits.extend(
                    outcome
                        .rule_results
                        .into_iter()
                        .filter(|r| r.matched)
                        .map(|r| r.rule_id),
                );
            }
        }
        let decision_ok = actual == test.expect;
        let ok = decision_ok && (test.rule.is_empty() || hits.contains(&test.rule));
        let expected = if test.rule.is_empty() {
            test.expect
        } else {
            format!("{} with rule {:?}", test.expect, test.rule)
        };
        let message = if ok {
            format!("{actual}{note}")
        } else {
            let key = if decision_ok { "rule" } else { "expect" };
            let msg = format!("tests[{i}] {name}: expected {expected}, got {actual} for {agent} call {call} with matching rules {hits:?}. Check the rule or expectation and run tg test again.{note}");
            match policy.source_lines.get(&format!("tests[{i}].{key}")) {
                Some(line) => format!("{}:{line}: {msg}", path.display()),
                None => diagnostic(path, source, msg),
            }
        };
        results.push(TestResult { name, ok, message });
    }
    Ok(results)
}

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|arg| arg.starts_with('-')) {
        eprintln!("Usage: tg test FILE...\nPass a policy file, for example tg test policies/coding_agent_shell.yaml.");
        return if args == ["-h"] || args == ["--help"] {
            0
        } else {
            2
        };
    }
    let mut code = 0;
    for file in args {
        match run_file(Path::new(file)) {
            Err(error) => {
                eprintln!("test: {error}");
                code = 1;
            }
            Ok(results) => {
                if results.is_empty() {
                    println!("{file}: no tests. Add examples under tests in a version 2 policy.")
                }
                for result in results {
                    if result.ok {
                        println!("{file}: ok {}: {}", result.name, result.message);
                    } else {
                        println!("{}", result.message);
                        if code == 0 {
                            code = 3;
                        }
                    }
                }
            }
        }
    }
    if code == 0 {
        println!("Checks finished.");
    }
    code
}
