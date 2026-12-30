//! Shared helpers for loading policies, settings, and formatting JSON.

use std::io::BufRead;
use std::path::Path;

use crate::install::home;
use crate::version::ENGINE_VERSION;
use tg_audit::go_json::write_go_json_string;
use tg_engine::{ActiveCall, Facts, Outcome, RuleOutcome};
use tg_policy::{
    load_dir, load_file, program_dir, validate_policy_set, Error, Policy, PolicyMode, Settings,
};

/// Loads one policy file or all *.yaml/*.yml files in a directory, validating the set.
pub fn load_policy_set(policy_dir: &str, policy_file: &str) -> Result<Vec<Policy>, Error> {
    let policies = if !policy_file.is_empty() {
        vec![load_file(Path::new(policy_file)).map_err(|e| e.at(policy_file))?]
    } else {
        load_dir(Path::new(policy_dir))?
    };
    validate_policy_set(&policies).map_err(|e| e.at("validate policy set"))?;
    Ok(policies)
}

/// The settings of the commands that read policy files directly.
pub fn settings(caller_mode: PolicyMode) -> Settings {
    let user_home = home()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_default();
    Settings {
        engine_version: ENGINE_VERSION.to_string(),
        home: user_home.clone(),
        shell_home: user_home,
        windows_paths: cfg!(windows),
        fold_paths: cfg!(target_os = "macos"),
        caller_mode,
        program_dir: program_dir(),
        ..Settings::default()
    }
}

use crate::flags::{FlagSet, ParsedFlags};
use tg_engine::{Engine, Mode};
use tg_policy::{Condition, PluginConfig, Rule, Value};

pub fn references(c: &Condition, name: Option<&str>) -> bool {
    (c.llm_classify.is_some() && name.is_none_or(|n| n == "llm-classify"))
        || c.plugin
            .as_ref()
            .is_some_and(|p| name.is_none_or(|n| n == p.name))
        || c.and
            .iter()
            .chain(&c.or)
            .chain(c.not.as_deref())
            .any(|c| references(c, name))
}

pub fn plugins(parsed: &ParsedFlags, policies: &[Policy]) -> Result<Vec<PluginConfig>, String> {
    let mut configs: Vec<PluginConfig> = Vec::new();
    for raw in parsed.get_list("plugin") {
        let cfg = PluginConfig::from_option(raw).map_err(|e| e.to_string())?;
        if cfg.name != "llm-classify"
            && !policies
                .iter()
                .flat_map(|p| &p.rules)
                .any(|r| references(&r.conditions, Some(&cfg.name)))
        {
            return Err(format!(
                "unknown plug-in {:?}. Use a name from the policy.",
                cfg.name
            ));
        }
        if !crate::install::executable(Path::new(&cfg.path)) {
            return Err(format!(
                "plug-in {:?}: {} is not executable",
                cfg.name, cfg.path
            ));
        }
        if configs.iter().any(|c| c.name == cfg.name) {
            return Err(format!("duplicate -plugin for {:?}", cfg.name));
        }
        configs.push(cfg);
    }
    Ok(configs)
}

pub fn failure(verb: &str, code: i32, error: impl std::fmt::Display) -> i32 {
    eprintln!("{verb}: {error}");
    code
}

pub fn open_engine(
    verb: &str,
    plugins: Vec<PluginConfig>,
    policies: &[Policy],
    mode: PolicyMode,
    quick: bool,
) -> Result<Engine, i32> {
    let mut cfg = settings(mode);
    cfg.plugins = plugins;
    cfg.follow_allowed = verb != "evaluate";
    let bytes = tg_policy::compile(policies, &[], &cfg, quick).map_err(|e| failure(verb, 1, e))?;
    Engine::open(bytes).map_err(|e| failure(verb, 1, e))
}

pub struct Input {
    pub flags: ParsedFlags,
    pub policies: Vec<Policy>,
    pub engine: Engine,
    pub mode: Mode,
}

impl Input {
    pub fn parse(verb: &'static str, flags: FlagSet, args: &[String]) -> Result<Self, i32> {
        let flags = flags.policy().options(args)?;
        let dir = flags.get_str("policy-dir");
        let file = flags.get_str("policy");
        let key = if verb == "evaluate" { "call" } else { "calls" };
        if dir.is_empty() == file.is_empty() {
            return Err(failure(
                verb,
                2,
                "choose either -policy FILE or -policy-dir DIR",
            ));
        }
        if flags.get_str(key).is_empty() {
            return Err(failure(verb, 2, format!("-{key} is required")));
        }
        let (mode, policy_mode) = match flags.get_str("mode") {
            "shadow" => (Mode::Shadow, PolicyMode::Shadow),
            "enforcement" | "" => (Mode::Enforcement, PolicyMode::Enforcement),
            other => {
                return Err(failure(
                    verb,
                    2,
                    format!("unknown -mode {other:?}, choose enforcement or shadow"),
                ))
            }
        };
        let mut policies = load_policy_set(dir, file).map_err(|e| failure(verb, 1, e))?;
        if policies.is_empty() && verb != "coverage" {
            return Err(failure(verb, 1, "no policies loaded"));
        }
        let plugins = plugins(&flags, &policies).map_err(|e| failure(verb, 2, e))?;
        if verb == "coverage" {
            crate::lint::compiles(&policies).map_err(|e| failure(verb, 1, e))?;
            // Coverage asks only which policies apply to a call. A stand-in rule for each policy answers
            // that without the plug-ins that the real rules need.
            for p in &mut policies {
                p.rules = vec![Rule {
                    conditions: Condition {
                        field: "tool_name".into(),
                        operator: "eq".into(),
                        value: Some(Value::String(String::new())),
                        ..Condition::default()
                    },
                    effect: "allow".into(),
                    ..Rule::default()
                }];
            }
        }
        let engine = open_engine(verb, plugins, &policies, policy_mode, true)?;
        Ok(Self {
            flags,
            policies,
            engine,
            mode,
        })
    }

    /// Reads one call per line and passes the facts that the engine found in it to `visit`.
    pub fn calls(
        &self,
        verb: &str,
        mut visit: impl FnMut(usize, Facts, &mut ActiveCall<'_>) -> Result<(), String>,
    ) -> Result<(usize, String), i32> {
        let path = self.flags.get_str("calls");
        let mut reader: Box<dyn BufRead> = if path == "-" {
            Box::new(std::io::stdin().lock())
        } else {
            let file =
                std::fs::File::open(path).map_err(|e| failure(verb, 1, format!("{path}: {e}")))?;
            Box::new(std::io::BufReader::new(file))
        };
        let (mut malformed, mut first) = (0, String::new());
        let (mut number, mut line) = (0, Vec::new());
        loop {
            number += 1;
            line.clear();
            let size = reader
                .read_until(b'\n', &mut line)
                .map_err(|e| failure(verb, 1, format!("{path}:{number}: {e}")))?;
            if size == 0 {
                return Ok((malformed, first));
            }
            let raw = line.trim_ascii();
            if raw.is_empty() {
                continue;
            }
            let result = self.engine.with_read("envelope", raw, |facts, call| {
                // Coverage in 0.8.1 counts whitespace-only tool names.
                if facts.tool.is_empty() || (verb == "simulate" && facts.tool.trim().is_empty()) {
                    return Err(
                        "action envelope must be a non-null JSON object with a non-empty tool_name"
                            .into(),
                    );
                }
                visit(number, facts, call)
            });
            if let Err(e) = result.map_err(|e| e.to_string()).and_then(|r| r) {
                malformed += 1;
                if first.is_empty() {
                    first = format!("line {number}: {e}");
                }
            }
        }
    }
}

/// Formats an engine `Outcome` as one JSON line with the fields and the order of 0.8.1.
pub fn format_evaluation_result_json(o: &Outcome) -> String {
    let mut out = Json(Vec::with_capacity(512));
    out.0.push(b'{');
    out.text("decision", o.decision.as_str());
    out.text("action_taken", o.action_taken.as_str());
    out.optional("decision_reason", &o.reason);
    out.text("effective_mode", o.effective_mode.as_str());
    out.scalar("policies_matched", o.policies_matched);
    out.scalar("rules_evaluated", o.rules_evaluated);
    out.scalar("rules_triggered", o.rules_triggered);
    out.key("rule_results");
    if o.rule_results.is_empty() {
        out.0.extend_from_slice(b"null");
    } else {
        out.rules(o.rule_results.iter());
    }
    if o.rule_results.iter().any(|r| r.applied) {
        out.key("applied_rule_results");
        out.rules(o.rule_results.iter().filter(|r| r.applied));
    }
    for (key, index) in [
        ("primary_citation", o.primary_index),
        ("applied_primary_citation", o.applied_primary_index),
    ] {
        if let Some(r) = index.and_then(|i| o.rule_results.get(i)) {
            out.citation(key, &r.citation_json);
        }
    }
    out.scalar("is_near_miss", o.is_near_miss);
    out.optional("suggested_response", &o.suggested_response);
    out.0.push(b'}');
    String::from_utf8(out.0).expect("JSON output is UTF-8")
}

// Keys are fixed. Values need Go's HTML escaping and field order.
struct Json(Vec<u8>);
impl Json {
    fn key(&mut self, key: &'static str) {
        if self.0.last() != Some(&b'{') {
            self.0.push(b',');
        }
        self.0.push(b'"');
        self.0.extend_from_slice(key.as_bytes());
        self.0.extend_from_slice(b"\":");
    }

    fn text(&mut self, key: &'static str, value: &str) {
        self.key(key);
        write_go_json_string(&mut self.0, value, true);
    }

    fn optional(&mut self, key: &'static str, value: &str) {
        if !value.is_empty() {
            self.text(key, value);
        }
    }

    fn scalar(&mut self, key: &'static str, value: impl std::fmt::Display) {
        self.key(key);
        self.0.extend_from_slice(value.to_string().as_bytes());
    }

    fn rules<'a>(&mut self, rules: impl Iterator<Item = &'a RuleOutcome>) {
        self.0.push(b'[');
        for (i, r) in rules.enumerate() {
            if i > 0 {
                self.0.push(b',');
            }
            self.0.push(b'{');
            self.text("rule_id", &r.rule_id);
            self.text("rule_name", &r.rule_name);
            self.text("policy_id", &r.policy_id);
            if r.policy_version != 0 {
                self.scalar("policy_version", r.policy_version);
            }
            self.scalar("matched", r.matched);
            self.text("effect", r.effect.as_str());
            self.optional("severity", &extract_severity_from_log_mid(&r.log_mid));
            self.citation("citation", &r.citation_json);
            if r.matched {
                self.optional("details", &r.detail);
            }
            self.0.push(b'}');
        }
        self.0.push(b']');
    }

    /// Emits a citation as a JSON object: empty members are left out, HTML signs are escaped.
    fn citation(&mut self, key: &'static str, raw: &str) {
        let val: serde_json::Value = serde_json::from_str(raw).unwrap_or_default();
        let field = |name: &str| val[name].as_str().unwrap_or("");
        self.key(key);
        self.0.push(b'{');
        self.text("document_id", field("document_id"));
        for k in ["document_title", "section"] {
            self.optional(k, field(k));
        }
        for k in ["page", "line"] {
            if let Some(n) = val[k].as_i64().filter(|&n| n != 0) {
                self.scalar(k, n);
            }
        }
        self.text("excerpt", field("excerpt"));
        self.0.push(b'}');
    }
}

/// Extracts `"severity":"..."` from `tg_rule_rec.log_mid` (written by tg-policy compiler).
fn extract_severity_from_log_mid(log_mid: &str) -> String {
    let Some(pos) = log_mid.find("\"severity\":") else {
        return String::new();
    };
    let rest = &log_mid[pos + "\"severity\":".len()..];
    // Parse just the JSON string value at the start of `rest`.
    let mut de = serde_json::Deserializer::from_str(rest).into_iter::<String>();
    de.next().and_then(Result::ok).unwrap_or_default()
}
