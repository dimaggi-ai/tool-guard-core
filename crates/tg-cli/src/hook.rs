//! `tg hook` command: 0.8.1-compatible PreToolUse hook using the C engine (`tg_hook_run`).

use std::collections::HashSet;
use std::env;
use std::io::{self, Read};
use std::path::Path;

use tg_audit::go_json::write_go_json_string;
use tg_audit::{
    stamp_provenance, Timestamp, Trace, Writer, ACTION_ALLOWED, ACTION_DENIED, ACTION_ESCALATED,
    DECISION_ALLOWED, DECISION_DENIED, DECISION_ESCALATED,
};
use tg_engine::{run_hook, ActionTaken, Engine, Error, Mode};
use tg_policy::{
    compile, lower, policy_set_hash, system_policies, Effect, OnAllow, PolicyMode, PolicyStatus,
    Protection, Settings,
};

use crate::common::{load_policy_set, settings};
use crate::flags::{FlagSet, ParseOutcome};
use crate::version::ENGINE_VERSION;

const MAX_HOOK_STDIN: usize = 1 << 20;
const LIMIT: &str = "Tool Guard cannot check this call because it reaches a size limit.";

const HOOK_USAGE: &str = "tg hook - PreToolUse guard for coding agents

Usage:
  tg hook (-policy-dir DIR | -policy FILE) [-mode shadow|enforcement]
          [-agent-id NAME] [-fail-closed] [-fail-closed-tools bash,write,edit]
          [-protect-path PATH ...] [-protect-paths P1,P2]
          [-protect-self] [-unknown-tools-deny] [-plugin NAME=PATH]...

Reads ONE PreToolUse JSON object on stdin, evaluates it, and writes a
hookSpecificOutput permissionDecision (deny|ask|allow) to stdout. Always
exits 0.
";

// Help for this command is HOOK_USAGE. The 0.8.1 entry has the same flags except -plugin.
pub fn legacy_flags() -> FlagSet {
    FlagSet::new("hook")
        .string("policy", "", "")
        .string("policy-dir", "", "")
        .string("mode", "enforcement", "")
        .string("agent-id", "coding-agent", "")
        .bool("fail-closed", false, "")
        .string("fail-closed-tools", "", "")
        .string("protect-paths", "", "")
        .repeatable("protect-path", "")
        .bool("protect-self", false, "")
        .string("audit-log", "", "")
        .bool("unknown-tools-deny", false, "")
}

pub fn run(args: &[String]) -> i32 {
    let fs_spec = legacy_flags().plugins();
    let parsed = match fs_spec.parse(args) {
        ParseOutcome::Ok(p) => p,
        ParseOutcome::Help => {
            eprint!("{HOOK_USAGE}");
            return 0;
        }
        ParseOutcome::Err(e) if e.contains("-plugin") => {
            emit_hook_json("deny", &e);
            return 0;
        }
        ParseOutcome::Err(_) => {
            let fc = args_mention_fail_closed(args);
            let (dec, reason) = fail_unattributable(fc, "flag parse error");
            emit_hook_json(dec, &reason);
            return 0;
        }
    };

    let policy_dir = parsed.get_str("policy-dir");
    let policy_file = parsed.get_str("policy");
    let mode_str = parsed.get_str("mode");
    let fail_closed = parsed.get_bool("fail-closed");
    let fail_tools = parse_csv_set(parsed.get_str("fail-closed-tools"));
    let unknown_tools_deny = parsed.get_bool("unknown-tools-deny");

    let any_fail_closed = fail_closed || !fail_tools.is_empty();
    let mut protect_list = collect_protect_paths(&parsed);
    let log_path = match tg_audit::resolve_log_path(
        Path::new(parsed.get_str("audit-log")),
        parsed.get_bool("protect-self").then_some(&mut protect_list),
    ) {
        Ok(path) => path,
        Err(e) => {
            emit_hook_json("deny", &format!("Cannot resolve audit log: {e}"));
            return 0;
        }
    };
    let caller_mode = if mode_str == "shadow" {
        PolicyMode::Shadow
    } else {
        PolicyMode::Enforcement
    };

    let mut settings = Settings {
        log_path,
        on_unreadable: if any_fail_closed {
            Effect::Deny
        } else {
            Effect::Allow
        },
        agent_id: parsed.get_str("agent-id").to_owned(),
        on_allow: OnAllow::Approve,
        follow_allowed: false,
        ..settings(caller_mode)
    };

    let fallback = |paths: &[String], settings: &Settings, error: tg_policy::Error, enforced| {
        // 0.8.1 loads a policy with this mark. Its rules must not end with an exchange of the program.
        let refused = enforced && (error.only_new || !parsed.get_list("plugin").is_empty());
        let refused = refused.then(|| error.to_string());
        decide_without_policy(paths, settings, fail_closed, &fail_tools, refused);
        0
    };
    // Without a source, still enforce protected paths before falling back.
    if policy_dir.is_empty() && policy_file.is_empty() {
        return fallback(
            &protect_list,
            &settings,
            "Specify -policy FILE or -policy-dir DIR.".into(),
            true,
        );
    }
    let policies = match load_policy_set(policy_dir, policy_file) {
        Ok(p) if !p.is_empty() => p,
        result => {
            let error = result.err().unwrap_or_else(|| "no policies loaded".into());
            eprintln!("tg hook: no policy enforced for this call: {error}");
            return fallback(&protect_list, &settings, error, true);
        }
    };
    // `-mode` only names the caller's mode in the log. The mode of a policy decides whether it blocks.
    let enforced = any_fail_closed
        || unknown_tools_deny
        || !protect_list.is_empty()
        || policies
            .iter()
            .any(|p| p.status == PolicyStatus::Approved && p.mode == PolicyMode::Enforcement);

    settings.plugins = match crate::common::plugins(&parsed, &policies) {
        Ok(plugins) => plugins,
        Err(e) => {
            emit_hook_json("deny", &e);
            return 0;
        }
    };
    let prot = Protection {
        paths: protect_list.clone(),
        unknown_tools: unknown_tools_deny,
        compat: true,
        ..Protection::default()
    };
    let system = match system_policies(&prot, &policies) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tg hook: system policies failed: {e}");
            return fallback(&[], &settings, e, enforced);
        }
    };

    let tgp = match compile(&policies, &system, &settings, true) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("tg hook: policy compile failed: {e}");
            return fallback(&protect_list, &settings, e, enforced);
        }
    };

    // The C hook owns input, evaluation, logging and the compatibility reply.
    if run_hook(Ok(&tgp), "compat") != 0 {
        // The engine named the limit on standard error. Padding must not carry a call past the rules.
        if enforced {
            emit_hook_json("deny", LIMIT);
        } else {
            emit_hook_json("allow", "");
        }
    }
    0
}

fn to_abs_string(raw: &str, cwd: Option<&Path>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Some(trimmed.to_string())
    } else {
        cwd.map(|wd| wd.join(p).to_string_lossy().into_owned())
            .or_else(|| Some(trimmed.to_string()))
    }
}

pub fn collect_protect_paths(flags: &crate::flags::ParsedFlags) -> Vec<String> {
    let csv = flags.get_str("protect-paths");
    let repeatable = flags.get_list("protect-path");
    let policy_dir = flags.get_str("policy-dir");
    let policy_file = flags.get_str("policy");
    let cwd = env::current_dir().ok();
    let mut out = Vec::new();
    if flags.get_bool("protect-self") {
        out.extend(to_abs_string(policy_dir, cwd.as_deref()));
        if !policy_file.is_empty() {
            let parent = Path::new(policy_file)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            out.extend(to_abs_string(&parent.to_string_lossy(), cwd.as_deref()));
        }
        if let Some(home) = crate::install::home() {
            out.push(home.join(".claude").to_string_lossy().into_owned());
        }
    }
    out.extend(
        csv.split(',')
            .chain(repeatable.iter().map(String::as_str))
            .filter_map(|raw| to_abs_string(raw, cwd.as_deref())),
    );
    out
}

fn decide_without_policy(
    protect_list: &[String],
    settings: &Settings,
    fail_closed: bool,
    fail_tools: &HashSet<String>,
    refused: Option<String>,
) {
    let audit_log = &settings.log_path;
    let agent_id = &settings.agent_id;
    let any_fail_closed = fail_closed || !fail_tools.is_empty();
    let mut raw = Vec::new();
    let mut limited = io::stdin().take((MAX_HOOK_STDIN + 1) as u64);
    if limited.read_to_end(&mut raw).is_err() {
        let (dec, reason) = fail_unattributable(any_fail_closed, "stdin read error");
        emit_hook_json(dec, &reason);
        return;
    }
    let tool = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| match v.as_object()?.get("tool_name") {
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(lower(s.trim())),
            None | Some(serde_json::Value::Null | serde_json::Value::String(_)) => {
                Some("bash".to_owned())
            }
            _ => None,
        });
    // Enforce protected paths even when policy loading failed or no policy flag was given.
    if let Some(reason) = refused.or_else(|| protected_denial(protect_list, settings, &raw)) {
        emit_hook_json("deny", &reason);
        if !audit_log.is_empty() {
            let tool = tool.as_deref().unwrap_or("bash");
            let _ = append_error_audit(audit_log, agent_id, tool, "deny", &reason);
        }
        return;
    }
    let Some(tool) = tool else {
        let why = if raw.len() > MAX_HOOK_STDIN {
            "oversized stdin"
        } else {
            "malformed JSON"
        };
        let (dec, reason) = fail_unattributable(any_fail_closed, why);
        emit_hook_json(dec, &reason);
        return;
    };
    let (dec, reason) = fail_decide(fail_closed, fail_tools, &tool);
    emit_hook_json(dec, &reason);

    if !audit_log.is_empty() {
        if let Err(e) = append_error_audit(audit_log, agent_id, &tool, dec, &reason) {
            eprintln!("tg hook: audit append failed - decision unchanged, record not written: {e}");
        }
    }
}

fn protected_denial(paths: &[String], settings: &Settings, raw: &[u8]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let prot = Protection {
        paths: paths.to_vec(),
        unknown_tools: false,
        compat: true,
        ..Protection::default()
    };
    let system = system_policies(&prot, &[]).ok()?;
    let bytes = compile(&[], &system, settings, true).ok()?;
    let result = match Engine::open(bytes)
        .ok()?
        .decide("compat", raw, Mode::Enforcement)
    {
        Err(Error::InvalidJson(_)) => return None,
        Err(_) => return Some(LIMIT.to_owned()),
        Ok(result) => result,
    };
    if result.action_taken != ActionTaken::Denied && result.blocked.is_none() {
        return None;
    }
    Some(if result.message.is_empty() {
        result.reason
    } else {
        result.message
    })
}

fn append_error_audit(
    audit_log: &str,
    agent_id: &str,
    tool: &str,
    dec: &str,
    reason: &str,
) -> Result<(), String> {
    let now = Timestamp::now_utc();
    let ns = (now.unix_secs() as i128) * 1_000_000_000 + (now.subsec_nanos() as i128);
    let (decision, action_taken) = match dec {
        "deny" => (DECISION_DENIED, ACTION_DENIED),
        "ask" => (DECISION_ESCALATED, ACTION_ESCALATED),
        _ => (DECISION_ALLOWED, ACTION_ALLOWED),
    };
    #[derive(serde::Deserialize)]
    struct Compat {
        default_group: String,
        tools: Vec<[String; 3]>,
    }
    let compat: Compat = serde_json::from_str(include_str!("../../tg-policy/agents/compat.json"))
        .map_err(|e| e.to_string())?;
    let mut trace = Trace {
        trace_id: format!("trc-{ns}"),
        timestamp: now,
        org_id: "local".to_string(),
        envelope_id: format!("hook-{ns}"),
        agent_id: agent_id.to_string(),
        session_id: "tg-hook".to_string(),
        tool_name: tool.to_string(),
        tool_group: compat
            .tools
            .into_iter()
            .find(|t| t[0] == tool)
            .map(|[_, _, group]| group)
            .unwrap_or(compat.default_group),
        amount: 0.0,
        amount_parse_status: "ok".to_string(),
        decision: decision.to_string(),
        action_taken: action_taken.to_string(),
        decision_reason: reason.to_string(),
        ..Trace::default()
    };
    let empty_hash = policy_set_hash(&[]);
    stamp_provenance(&mut trace, ENGINE_VERSION, &empty_hash).map_err(|e| e.to_string())?;
    let writer = Writer::new(audit_log);
    writer.append(&mut trace).map_err(|e| e.to_string())?;
    Ok(())
}

fn fail_decide(
    fail_closed: bool,
    fail_tools: &HashSet<String>,
    tool: &str,
) -> (&'static str, String) {
    if !fail_tools.is_empty() {
        if fail_tools.contains(tool) {
            return (
                "deny",
                format!(
                    "Tool Guard hook could not evaluate; failing closed for tool {tool:?} (-fail-closed-tools)"
                ),
            );
        }
        return ("allow", String::new());
    }
    if fail_closed {
        return (
            "deny",
            "Tool Guard hook could not evaluate; failing closed (-fail-closed)".to_string(),
        );
    }
    ("allow", String::new())
}

fn fail_unattributable(any_fail_closed: bool, why: &str) -> (&'static str, String) {
    if any_fail_closed {
        (
            "deny",
            format!(
                "Tool Guard hook could not read/parse the tool call ({why}); failing closed (fail-closed engaged)"
            ),
        )
    } else {
        ("allow", String::new())
    }
}

fn emit_hook_json(decision: &str, reason: &str) {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(
        b"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":",
    );
    write_go_json_string(&mut out, decision, true);
    if !reason.is_empty() {
        out.extend_from_slice(b",\"permissionDecisionReason\":");
        write_go_json_string(&mut out, reason, true);
    }
    out.extend_from_slice(b"}}");
    println!("{}", String::from_utf8(out).expect("UTF-8"));
}

fn parse_csv_set(s: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for part in s.split(',') {
        let p = lower(part.trim());
        if !p.is_empty() {
            out.insert(p);
        }
    }
    out
}

fn args_mention_fail_closed(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].trim_start_matches('-');
        if a == "fail-closed" || a == "fail-closed=true" || a == "fail-closed=1" {
            return true;
        }
        if let Some(rest) = a.strip_prefix("fail-closed-tools=") {
            if !parse_csv_set(rest).is_empty() {
                return true;
            }
        }
        if a == "fail-closed-tools" && i + 1 < args.len() {
            if !parse_csv_set(&args[i + 1]).is_empty() {
                return true;
            }
            i += 1;
        }
        i += 1;
    }
    false
}
