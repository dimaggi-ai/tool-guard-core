//! `tg lint` command: static checks on a policy YAML file.

use std::collections::BTreeSet;
use std::fs;

use tg_policy::lint::{lint_policy, LintFinding};
use tg_policy::{
    compile, parse_policy_str, Condition, Error, PluginConfig, Policy, PolicyMode, PolicyStatus,
};

use crate::common::settings;
use crate::flags::FlagSet;

#[derive(serde::Serialize)]
struct LintFindingOut<'a> {
    rule: &'a str,
    severity: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    suggest: &'a str,
}

pub fn run(args: &[String]) -> i32 {
    let fs_spec = FlagSet::new("lint").string("policy", "", "Path to policy YAML");

    let parsed = match fs_spec.options(args) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let policy_path = parsed.get_str("policy");
    if policy_path.is_empty() {
        eprintln!("lint: -policy is required");
        return 2;
    }

    let text = match fs::read_to_string(policy_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("lint: read policy: {e}");
            return 1;
        }
    };

    let mut policy = match parse_policy_str(&text, policy_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lint: {e}");
            return 1;
        }
    };

    let mut findings: Vec<LintFinding> = lint_policy(&policy);
    if findings.iter().all(|f| f.severity != "error") {
        policy.status = PolicyStatus::Approved;
        if let Err(e) = compiles(&[policy]) {
            findings.push(LintFinding {
                rule: "does-not-compile".into(),
                severity: "error".into(),
                message: e.to_string(),
                suggest: "change the rule; tg apply, tg hook and tg-proxy refuse this policy"
                    .into(),
            });
        }
    }
    let out: Vec<LintFindingOut<'_>> = findings
        .iter()
        .map(|f| LintFindingOut {
            rule: &f.rule,
            severity: &f.severity,
            message: &f.message,
            suggest: &f.suggest,
        })
        .collect();

    match serde_json::to_string_pretty(&out) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("lint: encode: {e}");
            return 1;
        }
    }

    if findings.iter().any(|f| f.severity == "error") {
        return 6;
    }
    0
}

/// Finds what only the compiler refuses: a removed check, or a policy above a size limit.
pub fn compiles(policies: &[Policy]) -> Result<(), Error> {
    let mut names = BTreeSet::new();
    for rule in policies.iter().flat_map(|p| &p.rules) {
        plugin_names(&rule.conditions, &mut names);
    }
    let mut settings = settings(PolicyMode::Enforcement);
    // The program of a plug-in belongs to the installation, so a missing one is no fault here.
    settings.plugins = names
        .into_iter()
        .map(|name| PluginConfig {
            name,
            path: "-".into(),
            sha256: "0".repeat(64),
            env: Vec::new(),
            time_ms: 0,
            max_output: 0,
        })
        .collect();
    compile(policies, &[], &settings, true).map(drop)
}

fn plugin_names(c: &Condition, names: &mut BTreeSet<String>) {
    if c.llm_classify.is_some() {
        names.insert("llm-classify".into());
    }
    names.extend(c.plugin.iter().map(|p| p.name.clone()));
    for c in c.and.iter().chain(&c.or).chain(c.not.as_deref()) {
        plugin_names(c, names);
    }
}
