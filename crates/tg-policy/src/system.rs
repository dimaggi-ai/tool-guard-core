//! System policies generated from installation protection settings.

use crate::compile::{
    is_absolute_path, readonly_tool_names, resolve_symlinks_best_effort, tool_list_regex,
    trim_go_space,
};
use crate::domain::*;
use crate::format::{TG_T_NULL, TG_T_TEXT};
use crate::pattern::regex_escape;
use crate::Error;

/// The tools that run a command: the names of 0.8.1 and those that Codex uses inside.
const COMMAND_TOOLS: [&str; 12] = [
    "bash",
    "shell",
    "sh",
    "run_command",
    "run",
    "exec",
    "command",
    "terminal",
    "exec_command",
    "local_shell",
    "shell_command",
    "powershell",
];

/// Its commands that change what it does. The shell reader finds them; the pattern is
/// for shells that do not treat a backslash as sh does.
const OWN_COMMANDS: &str = "apply|rollback|upgrade|protect|unprotect";
const AGENT_DIR: &str =
    r"(?i)(?:^|[/\\])\.(?:claude|codex|agents)(?:[/\\]+.*[/\\]\.\.)?(?:[/\\]+\.?)*\z";

fn matches(field: &str, pattern: &str) -> Condition {
    Condition {
        field: field.into(),
        operator: "regex".into(),
        value: Some(Value::String(pattern.into())),
        ..Condition::default()
    }
}

fn own_commands() -> Condition {
    let written = format!(
        r#"(?i)(?:\\tg(?:\.exe)?|\btg\.exe)["']?[ \t]+(?:-\S+[ \t]+)*["']?(?:{OWN_COMMANDS})\b"#
    );
    Condition {
        or: vec![
            matches("call.own_commands", &format!(r"\A(?:{OWN_COMMANDS})\z")),
            matches("call.shell_command", &written),
        ],
        ..Condition::default()
    }
}

/// A settings file of an agent program, or a copy into its folder. Any `..` in front of
/// the name of the file counts, whatever it leads to.
fn agent_settings() -> Condition {
    let sep = r"[/\\]+(?:.*[/\\]\.\.[/\\]+)?(?:\.[/\\]+)*";
    let files = format!(
        r"(?i)(?:^|[/\\])\.(?:claude{sep}settings(?:\.local)?\.json|codex{sep}(?:config\.toml|hooks\.json)|agents{sep}hooks\.json)\z"
    );
    Condition {
        or: vec![
            writes("regex", Value::String(files)),
            matches("call.copy_targets", AGENT_DIR),
        ],
        ..Condition::default()
    }
}

fn writes(operator: &str, value: Value) -> Condition {
    let targets = ["call.shell_writes", "call.file_targets", "call.patch_files"];
    Condition {
        or: targets
            .into_iter()
            .map(|field| Condition {
                field: field.into(),
                operator: operator.into(),
                value: Some(value.clone()),
                ..Condition::default()
            })
            .collect(),
        ..Condition::default()
    }
}

/// True if one file is inside `folders` and not in one of their `open` parts.
fn inside(folders: Vec<String>, open: Vec<String>) -> Condition {
    let list = folders.into_iter().map(Value::String).collect();
    let mut found = writes("inside", Value::Array(list));
    for test in &mut found.or {
        test.open.clone_from(&open);
    }
    found
}

fn make_system_policy(id: &str, name: &str, rules: Vec<Rule>) -> Policy {
    Policy {
        schema_version: 2,
        policy_id: id.to_string(),
        org_id: "system".to_string(),
        name: name.to_string(),
        version: 1,
        priority: 1,
        scope: PolicyScope {
            intentionally_global: true,
            ..PolicyScope::default()
        },
        rules,
        rules_explicit: true,
        ..Policy::default()
    }
}

fn make_rule(id: &str, name: &str, effect: &str, excerpt: &str, conditions: Condition) -> Rule {
    Rule {
        rule_id: id.to_string(),
        name: name.to_string(),
        description: String::new(),
        rule_type: "system".to_string(),
        enabled: None,
        conditions,
        effect: effect.to_string(),
        effect_config: EffectConfig::default(),
        citation: Citation {
            document_id: "tool-guard".to_string(),
            excerpt: excerpt.to_string(),
            ..Citation::default()
        },
        priority: 0,
    }
}

fn tool_in(names: &[String]) -> Condition {
    Condition {
        field: "tool_name".to_string(),
        operator: "regex".to_string(),
        value: Some(Value::String(tool_list_regex(names))),
        ..Condition::default()
    }
}

fn not_readonly_cond(compat: bool) -> Condition {
    Condition {
        not: Some(Box::new(tool_in(&readonly_tool_names(compat)))),
        ..Condition::default()
    }
}

/// The names of a protected path: as written and, if it differs, the real one without links and
/// without short Windows names such as `C:\PROGRA~1`.
fn names(raw: &str) -> Result<Vec<String>, Error> {
    let path = trim_go_space(raw);
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if !is_absolute_path(path, true) {
        return Err(Error::only_new(format!(
            "protected path {raw:?} must be absolute"
        )));
    }
    let real = tg_audit::real_path(path.as_ref()).ok();
    let real = real.and_then(|p| p.into_os_string().into_string().ok());
    let real = real.and_then(|p| resolve_symlinks_best_effort(&p, cfg!(windows)).or(Some(p)));
    let mut all = vec![path.to_string()];
    all.extend(real.filter(|real| real != path));
    if cfg!(windows) {
        // Git Bash opens "tool.exe" for the name "tool".
        let short = |s: &String| {
            let (name, end) = s.split_at_checked(s.len().checked_sub(4)?)?;
            end.eq_ignore_ascii_case(".exe").then(|| name.to_string())
        };
        let more: Vec<_> = all.iter().filter_map(short).collect();
        all.extend(more);
    }
    Ok(all)
}

/// Builds system policies from protection settings and the loaded user policies.
/// System policies are evaluated first with `TG_POL_SYSTEM` and do not affect `policy_set_hash`.
pub fn system_policies(p: &Protection, policies: &[Policy]) -> Result<Vec<Policy>, Error> {
    let mut out = Vec::new();

    // 1. tool-guard.protected-files
    let mut paths = Vec::new();
    for raw in &p.paths {
        paths.extend(names(raw)?);
    }
    let folder = names(&p.folder)?;
    let mut hit = Vec::new();
    if !paths.is_empty() {
        hit.push(inside(paths, Vec::new()));
    }
    if !folder.is_empty() {
        let parts = |top| p.open.iter().map(move |part| format!("{top}/{part}"));
        let open = folder.iter().flat_map(parts).collect();
        hit.push(inside(folder, open));
    }
    if !hit.is_empty() {
        let not_ro = not_readonly_cond(p.compat);
        let mut rules = Vec::new();

        // Rule 1: unknown-target (call.shell_writes has a TG_T_NULL value).
        rules.push(make_rule(
            "unknown-target",
            "Unknown shell write target",
            "deny",
            "Tool Guard cannot see which file this command changes. Write the full path instead of a variable.",
            Condition {
                and: vec![
                    not_ro.clone(),
                    Condition {
                        field: "call.shell_writes".to_string(),
                        type_mask: Some(TG_T_NULL),
                        ..Condition::default()
                    },
                ],
                ..Condition::default()
            },
        ));

        // Rule 2: protected-file (any of the three write-target fields hits a protected prefix).
        rules.push(make_rule(
            "protected-file",
            "Protected file write",
            "deny",
            "This file is protected. An agent may not change it.",
            Condition {
                and: vec![
                    not_ro,
                    Condition {
                        or: hit,
                        ..Condition::default()
                    },
                ],
                ..Condition::default()
            },
        ));

        // Rule 3: unreadable-command (not for compat / envelope). Only for the tools that run a command:
        // the hook formats give every tool that they do not know the group `shell`.
        if !p.compat {
            rules.push(make_rule(
                "unreadable-command",
                "Unreadable shell command",
                "deny",
                "Tool Guard cannot read this command.",
                Condition {
                    and: vec![
                        tool_in(&COMMAND_TOOLS.map(String::from)),
                        Condition {
                            not: Some(Box::new(Condition {
                                field: "call.shell_command".to_string(),
                                type_mask: Some(TG_T_TEXT),
                                ..Condition::default()
                            })),
                            ..Condition::default()
                        },
                    ],
                    ..Condition::default()
                },
            ));
        }

        out.push(make_system_policy(
            "tool-guard.protected-files",
            "Protected files",
            rules,
        ));
    }

    // 2. tool-guard.unknown-tools
    if p.unknown_tools {
        let mut known: Vec<String> = Vec::new();
        for pol in policies {
            if pol.status != PolicyStatus::Approved || pol.mode != PolicyMode::Enforcement {
                continue;
            }
            for t in &pol.scope.tool_names {
                if !t.is_empty() && !known.contains(t) {
                    known.push(t.clone());
                }
            }
        }
        let cond = if known.is_empty() {
            Condition::default()
        } else {
            let alts: Vec<String> = known.iter().map(|t| regex_escape(t)).collect();
            Condition {
                not: Some(Box::new(Condition {
                    field: "tool_name".to_string(),
                    operator: "regex".to_string(),
                    value: Some(Value::String(format!(r"(?s)\A(?:{})\z", alts.join("|")))),
                    ..Condition::default()
                })),
                ..Condition::default()
            }
        };
        let rule = make_rule(
            "unknown-tool",
            "Unknown tool",
            "deny",
            "This tool is not named in any policy.",
            cond,
        );
        out.push(make_system_policy(
            "tool-guard.unknown-tools",
            "Unknown tools",
            vec![rule],
        ));
    }

    // 3. tool-guard.own-commands (never for compat)
    if p.own_commands && !p.compat {
        let rule = make_rule(
            "own-commands",
            "Tool Guard management command",
            "escalate",
            "This command changes Tool Guard itself. A person has to approve it.",
            Condition {
                and: vec![not_readonly_cond(false), own_commands()],
                ..Condition::default()
            },
        );
        let files = make_rule(
            "agent-settings",
            "Agent settings write",
            "escalate",
            "This write changes agent settings. A person has to approve it.",
            Condition {
                and: vec![
                    not_readonly_cond(false),
                    // Unknown targets retain the original word, which can also match the pattern.
                    Condition {
                        not: Some(Box::new(Condition {
                            field: "call.shell_writes".into(),
                            type_mask: Some(TG_T_NULL),
                            ..Condition::default()
                        })),
                        ..Condition::default()
                    },
                    agent_settings(),
                ],
                ..Condition::default()
            },
        );
        out.push(make_system_policy(
            "tool-guard.own-commands",
            "Tool Guard own commands",
            vec![rule, files],
        ));
    }

    Ok(out)
}
