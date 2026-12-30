//! End-to-end tests for `system_policies`, `call.*` fields, and `tg hook` protection flags.
//! They use Unix paths and links.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tg_engine::{ActionTaken, Decision, Engine, Mode};
use tg_policy::{compile, parse_policy_str, system_policies, Protection, Settings};

fn tg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tg"))
}

fn run_tg_hook(args: &[&str], stdin_json: &str) -> serde_json::Value {
    let mut child = Command::new(tg_bin())
        .arg("hook")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tg hook");
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_json.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait tg hook");
    assert_eq!(out.status.code(), Some(0), "tg hook must always exit 0");
    serde_json::from_slice(&out.stdout).expect("valid hook JSON")
}

#[test]
fn system_policies_protected_files_symlinks_wildcards_and_agents() {
    let tmp = std::env::temp_dir().join(format!("tg-sys-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let prot = tmp.join("protected");
    let wild = tmp.join("team").join("a").join("secrets");
    let work = tmp.join("work");
    let sib = tmp.join("sibling");
    for d in [&prot, &wild, &work, &sib] {
        fs::create_dir_all(d).unwrap();
    }
    let link_prot = tmp.join("link_prot");
    symlink(&prot, &link_prot).unwrap();

    let paths = vec![
        prot.to_string_lossy().into_owned(),
        tmp.join("team/*/secrets").to_string_lossy().into_owned(),
        tmp.join("deep/**/vault").to_string_lossy().into_owned(),
    ];

    // Non-compat system policies: includes unreadable-command and own-commands.
    let p_user = parse_policy_str(
        "policy_id: user\norg_id: o\nname: u\nversion: 1\nscope:\n  tool_names: [bash, write, write_file, apply_patch]\nrules: []\n",
        "u.yaml",
    )
    .unwrap();
    let sys = system_policies(
        &Protection {
            paths: paths.clone(),
            unknown_tools: true,
            own_commands: true,
            compat: false,
            ..Protection::default()
        },
        std::slice::from_ref(&p_user),
    )
    .unwrap();
    assert_eq!(sys.len(), 3);

    let settings = Settings {
        home: "/users/me".to_string(),
        shell_home: "/users/me".to_string(),
        ..Settings::default()
    };
    let bytes = compile(std::slice::from_ref(&p_user), &sys, &settings, false).unwrap();
    let eng = Engine::open(bytes).unwrap();

    // 1. Symlink write via Claude hook is denied with protected-file message.
    let link_target = link_prot.join("policy.yaml");
    let call_link = format!(
        "{{\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":{:?}}}}}",
        link_target.to_string_lossy()
    );
    let out = eng
        .decide("claude", call_link.as_bytes(), Mode::Shadow)
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    assert!(out.message.contains("This file is protected"));

    // 2. Unknown shell target ($DIR/f) is denied with unknown-target message.
    let out = eng
        .decide(
            "claude",
            br#"{"tool_name":"Bash","tool_input":{"command":"rm $DIR/f"}}"#,
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    assert!(out.message.contains("cannot see which file"));

    // 3. Unreadable shell command (shell group tool without text command) is denied.
    let out = eng
        .decide(
            "claude",
            br#"{"tool_name":"Bash","tool_input":{}}"#,
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    assert!(out.message.contains("cannot read this command"));

    // 4. Wildcard * and ** protected prefixes match via Antigravity Path and Codex apply_patch.
    let wild_target = wild.join("key.pem");
    let call_agy = format!(
        "{{\"toolCall\":{{\"name\":\"write_file\",\"args\":{{\"Path\":{:?},\"Content\":\"x\"}}}}}}",
        wild_target.to_string_lossy()
    );
    let out = eng
        .decide("antigravity", call_agy.as_bytes(), Mode::Enforcement)
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);

    let deep_target = tmp.join("deep/x/y/vault/secret");
    let call_patch = format!(
        "{{\"tool_name\":\"apply_patch\",\"tool_input\":{{\"command\":\"*** Begin Patch\\n*** Update File: {}\\n*** End Patch\"}}}}",
        deep_target.to_string_lossy()
    );
    let out = eng
        .decide("codex", call_patch.as_bytes(), Mode::Enforcement)
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);

    // 5. Read-only filesystem tool (view_file) is NOT blocked by protected-files (allowed if known).
    let sys_only = system_policies(
        &Protection {
            paths,
            unknown_tools: false,
            own_commands: true,
            compat: false,
            ..Protection::default()
        },
        &[],
    )
    .unwrap();
    let b2 = compile(&[], &sys_only, &settings, false).unwrap();
    let eng2 = Engine::open(b2).unwrap();
    let call_ro = format!(
        "{{\"tool_name\":\"view_file\",\"tool_input\":{{\"file_path\":{:?}}}}}",
        prot.join("policy.yaml").to_string_lossy()
    );
    let out = eng2
        .decide("claude", call_ro.as_bytes(), Mode::Enforcement)
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Allowed);

    // 6. own-commands escalates `tg apply` / `tg unprotect`, allows `tg status`.
    let out = eng2
        .decide(
            "claude",
            br#"{"tool_name":"Bash","tool_input":{"command":"tg unprotect claude -apply"}}"#,
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.decision, Decision::Escalated);
    assert_eq!(out.action_taken, ActionTaken::Escalated);
    assert!(out.message.contains("changes Tool Guard itself"));

    let out = eng2
        .decide(
            "claude",
            br#"{"tool_name":"Bash","tool_input":{"command":"tg status"}}"#,
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Allowed);

    // A tool without a command is not a command tool, whatever group the hook format gives it. Found with real calls.
    for (tool, input, want) in [
        (
            "Agent",
            r#"{"prompt":"look at the tests"}"#,
            ActionTaken::Allowed,
        ),
        ("mcp__server__status", "{}", ActionTaken::Allowed),
        (
            "mcp__server__run",
            r#"{"command":null}"#,
            ActionTaken::Allowed,
        ),
        (
            "mcp__server__run",
            r#"{"command":["rm","-rf","/x"]}"#,
            ActionTaken::Denied,
        ),
        ("Bash", r#"{"command":null}"#, ActionTaken::Denied),
        (
            "Bash",
            r#"{"command":["rm","-rf","/x"]}"#,
            ActionTaken::Denied,
        ),
        ("Bash", r#"{"cmd":"ls"}"#, ActionTaken::Allowed),
        (" SHELL ", r#"{"script":"ls"}"#, ActionTaken::Denied),
        ("exec_command", r#"{"argv":["ls"]}"#, ActionTaken::Denied),
        ("Read", r#"{"file_path":"/x"}"#, ActionTaken::Allowed),
    ] {
        for agent in ["claude", "codex", "antigravity"] {
            let call = format!(r#"{{"tool_name":{tool:?},"tool_input":{input}}}"#);
            let out = eng2
                .decide(agent, call.as_bytes(), Mode::Enforcement)
                .unwrap();
            assert_eq!(out.action_taken, want, "{agent} {call}: {}", out.message);
        }
    }

    // 7. unknown-tools denies undeclared tool name.
    let out = eng
        .decide(
            "claude",
            br#"{"tool_name":"mystery_tool","tool_input":{"command":"ls"}}"#,
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    assert!(out.message.contains("not named in any policy"));

    let _ = fs::remove_dir_all(&tmp);
}

fn eval_envelope(engine: &Engine, tool: &str, params: serde_json::Value) -> ActionTaken {
    let body = serde_json::json!({
        "envelope_id": "test-env",
        "agent_id": "test-agent",
        "tool_name": tool,
        "parameters": params,
    })
    .to_string();
    engine
        .decide("envelope", body.as_bytes(), Mode::Enforcement)
        .unwrap()
        .action_taken
}

#[test]
fn protect_081_go_suite_parity() {
    let tmp = std::env::temp_dir().join(format!("tg-p081-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let protected = tmp.join("protected");
    let sibling = tmp.join("sibling");
    fs::create_dir_all(&protected).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    let link_prot = tmp.join("link_prot");
    let link_sib = tmp.join("link_sib");
    symlink(&protected, &link_prot).unwrap();
    symlink(&sibling, &link_sib).unwrap();

    // Use the compatibility tool list for the protected folder.
    let sys = system_policies(
        &Protection {
            paths: vec!["/protected".to_string()],
            unknown_tools: false,
            compat: true,
            ..Protection::default()
        },
        &[],
    )
    .unwrap();
    let compiled = compile(&[], &sys, &Settings::default(), true).unwrap();
    let eng = Engine::open(compiled).unwrap();

    // A1: writable tools violate; benign path allowed.
    for tool in ["write", "edit", "notebookedit", "multiedit", "create"] {
        assert_eq!(
            eval_envelope(
                &eng,
                tool,
                serde_json::json!({"file_path": "/protected/secret.yaml"})
            ),
            ActionTaken::Denied,
            "A1 writable tool {tool} must deny"
        );
    }
    assert_eq!(
        eval_envelope(
            &eng,
            "write",
            serde_json::json!({"file_path": "/tmp/scratch.txt"})
        ),
        ActionTaken::Allowed
    );

    // A2: read-only tools do not violate.
    for tool in [
        "read",
        "readfile",
        "read_file",
        "glob",
        "grep",
        "ls",
        "list",
        "cat",
        "view",
        "search",
        "get",
        "fetch",
        "webfetch",
        "websearch",
    ] {
        assert_eq!(
            eval_envelope(
                &eng,
                tool,
                serde_json::json!({"file_path": "/protected/policy.yaml"})
            ),
            ActionTaken::Allowed,
            "A2 read-only tool {tool} must allow"
        );
    }

    // A3: canonical bypasses and boundary check.
    for path in [
        "/protected/../protected/secret",
        "/protected/./x",
        "/protected//x",
        "/protected/x/",
        "/protected",
    ] {
        assert_eq!(
            eval_envelope(&eng, "write", serde_json::json!({"file_path": path})),
            ActionTaken::Denied,
            "A3 canonical bypass {path} must deny"
        );
    }
    assert_eq!(
        eval_envelope(
            &eng,
            "write",
            serde_json::json!({"file_path": "/protectedx/file"})
        ),
        ActionTaken::Allowed
    );

    // A4: empty/blank prefixes produce no policies.
    assert!(system_policies(
        &Protection {
            paths: vec!["".to_string(), "  ".to_string()],
            unknown_tools: false,
            compat: true,
            ..Protection::default()
        },
        &[],
    )
    .unwrap()
    .is_empty());

    // A5: shell writes & shell read-only.
    for cmd in [
        "echo x > /protected/f",
        "printf '%s\\n' stuff >> /protected/policy.yaml",
        "rm /protected/f",
        "sed -i s/old/new/ /protected/f",
        "tee /protected/f",
        "dd if=/dev/urandom of=/protected/f bs=512 count=1",
        "cat /dev/stdin | tee /protected/policy.yaml",
    ] {
        assert_eq!(
            eval_envelope(&eng, "bash", serde_json::json!({"command": cmd})),
            ActionTaken::Denied,
            "A5 shell write {cmd:?} must deny"
        );
    }
    for cmd in [
        "cat /protected/policy.yaml",
        "rm /tmp/scratch.txt",
        "echo hello > /tmp/out.txt",
    ] {
        assert_eq!(
            eval_envelope(&eng, "bash", serde_json::json!({"command": cmd})),
            ActionTaken::Allowed,
            "A5 benign shell {cmd:?} must allow"
        );
    }

    // A6: expansions & concatenated quoting.
    for cmd in [
        "rm $POLICY_DIR/rules.yaml",
        "dd of=$(echo /protected/f)",
        "rm '/prot'ected/f",
    ] {
        assert_eq!(
            eval_envelope(&eng, "bash", serde_json::json!({"command": cmd})),
            ActionTaken::Denied,
            "A6 shell {cmd:?} must deny"
        );
    }

    // A7: "path" key alias.
    assert_eq!(
        eval_envelope(
            &eng,
            "create",
            serde_json::json!({"path": "/protected/new.txt"})
        ),
        ActionTaken::Denied
    );

    // P1b & P3: symlinks, array-of-paths, nested edits (against real tmp dir).
    let sys_tmp = system_policies(
        &Protection {
            paths: vec![protected.to_string_lossy().into_owned()],
            unknown_tools: false,
            compat: true,
            ..Protection::default()
        },
        &[],
    )
    .unwrap();
    let eng_tmp =
        Engine::open(compile(&[], &sys_tmp, &Settings::default(), true).unwrap()).unwrap();
    assert_eq!(
        eval_envelope(
            &eng_tmp,
            "write",
            serde_json::json!({"file_path": link_prot.join("policy.yaml").to_string_lossy()}),
        ),
        ActionTaken::Denied
    );
    assert_eq!(
        eval_envelope(
            &eng_tmp,
            "write",
            serde_json::json!({"file_path": link_sib.join("x").to_string_lossy()}),
        ),
        ActionTaken::Allowed
    );
    assert_eq!(
        eval_envelope(
            &eng_tmp,
            "multiedit",
            serde_json::json!({"paths": [
                tmp.join("ok.txt").to_string_lossy(),
                protected.join("policy.yaml").to_string_lossy(),
            ]}),
        ),
        ActionTaken::Denied
    );
    assert_eq!(
        eval_envelope(
            &eng_tmp,
            "multiedit",
            serde_json::json!({"edits": [
                {"file_path": tmp.join("fine.txt").to_string_lossy()},
                {"file_path": protected.join("x").to_string_lossy()},
            ]}),
        ),
        ActionTaken::Denied
    );
    assert_eq!(
        eval_envelope(
            &eng_tmp,
            "multiedit",
            serde_json::json!({"paths": [
                tmp.join("a.txt").to_string_lossy(),
                tmp.join("b.txt").to_string_lossy(),
            ]}),
        ),
        ActionTaken::Allowed
    );

    // P1a + protect_option_token_test: relative path & option tokens when CWD is inside protected dir.
    let run_in_protected = |args: &[&str], stdin_json: &str| -> serde_json::Value {
        use std::io::Write;
        let mut child = Command::new(tg_bin())
            .arg("hook")
            .args(args)
            .current_dir(&protected)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin_json.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let prot_s = protected.to_str().unwrap();
    // P1a relative path resolves against CWD (= protected).
    let j = run_in_protected(
        &["-protect-path", prot_s],
        r#"{"tool_name":"write","tool_input":{"file_path":"policy.yaml"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    // Option tokens must NOT false-positive when CWD is inside protected dir.
    for cmd in [
        "rm -rf /tmp/foo",
        "cp -a /tmp/a /tmp/b",
        "git commit -m protected-sounding-message",
    ] {
        let j = run_in_protected(
            &["-protect-path", prot_s],
            &serde_json::json!({"tool_name":"bash","tool_input":{"command":cmd}}).to_string(),
        );
        assert_eq!(
            j["hookSpecificOutput"]["permissionDecision"], "allow",
            "option token {cmd:?} must not false-positive"
        );
    }
    // Real protected targets must still deny.
    for cmd in [
        format!("rm {prot_s}/x.yaml"),
        format!("rm -rf {prot_s}"),
        format!("rm -- {prot_s}/x.yaml"),
        format!("cp /tmp/a --target-directory={prot_s}"),
    ] {
        let j = run_in_protected(
            &["-protect-path", prot_s],
            &serde_json::json!({"tool_name":"bash","tool_input":{"command":cmd}}).to_string(),
        );
        assert_eq!(
            j["hookSpecificOutput"]["permissionDecision"], "deny",
            "protected target {cmd:?} must deny"
        );
    }

    // Hook B4/B5/B8 parity:
    // B4: deny before policy (no -policy flag), repeatable -protect-path preserving comma, allow unprotected, read not denied.
    let j = run_tg_hook(
        &["-protect-paths", "/guarded"],
        r#"{"tool_name":"write","tool_input":{"file_path":"/guarded/policy.yaml"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    let j = run_tg_hook(
        &["-protect-path", "/other", "-protect-path", "/guarded,exact"],
        r#"{"tool_name":"write","tool_input":{"file_path":"/guarded,exact/policy.yaml"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    let j = run_tg_hook(
        &["-protect-paths", "/guarded"],
        r#"{"tool_name":"write","tool_input":{"file_path":"/tmp/safe.txt"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "allow");

    let j = run_tg_hook(
        &["-protect-paths", "/guarded"],
        r#"{"tool_name":"read","tool_input":{"file_path":"/guarded/policy.yaml"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "allow");

    // B5: -protect-self denies write inside -policy-dir.
    let pol_dir = tmp.join("poldir");
    fs::create_dir_all(&pol_dir).unwrap();
    fs::write(
        pol_dir.join("p.yaml"),
        "policy_id: p\norg_id: o\nname: p\nversion: 1\nscope:\n  tool_names: [bash]\nrules: []\n",
    )
    .unwrap();
    let j = run_tg_hook(
        &["-policy-dir", pol_dir.to_str().unwrap(), "-protect-self"],
        &serde_json::json!({
            "tool_name": "write",
            "tool_input": {"file_path": pol_dir.join("evil.yaml").to_string_lossy()}
        })
        .to_string(),
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    // B8: -unknown-tools-deny off by default, declared tool allows, shadow policy does not count.
    let shadow_pol = tmp.join("shadow.yaml");
    fs::write(
        &shadow_pol,
        "policy_id: s\norg_id: o\nname: s\nversion: 1\nstatus: approved\nmode: shadow\nscope:\n  tool_names: [notify_slack]\nrules: []\n",
    )
    .unwrap();
    let j = run_tg_hook(
        &[
            "-policy",
            shadow_pol.to_str().unwrap(),
            "-unknown-tools-deny",
        ],
        r#"{"tool_name":"notify_slack","tool_input":{"message":"hi"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    let j = run_tg_hook(
        &["-policy", pol_dir.join("p.yaml").to_str().unwrap()],
        r#"{"tool_name":"write","tool_input":{"file_path":"/tmp/x"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "allow");

    let j = run_tg_hook(
        &[
            "-policy",
            pol_dir.join("p.yaml").to_str().unwrap(),
            "-unknown-tools-deny",
        ],
        r#"{"tool_name":"bash","tool_input":{"command":"echo ok"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "allow");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn tg_hook_protect_flags_and_hard_deny_on_removed_or_unconfigured() {
    let tmp = std::env::temp_dir().join(format!("tg-hook-p3-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let prot = tmp.join("guard");
    fs::create_dir_all(&prot).unwrap();

    let pol = tmp.join("p.yaml");
    fs::write(
        &pol,
        "policy_id: p\norg_id: o\nname: n\nversion: 1\nscope:\n  tool_names: [bash, write]\nrules: []\n",
    )
    .unwrap();

    let j = run_tg_hook(
        &[
            "-policy",
            pol.to_str().unwrap(),
            "-protect-path",
            prot.to_str().unwrap(),
        ],
        &format!(
            "{{\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":{:?}}}}}",
            prot.join("x").to_string_lossy()
        ),
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    let j = run_tg_hook(
        &["-policy", pol.to_str().unwrap(), "-unknown-tools-deny"],
        r#"{"tool_name":"other_tool","tool_input":{}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");

    // Hard-deny on removed sql_classify without -fail-closed.
    let sql_pol = tmp.join("sql.yaml");
    fs::write(
        &sql_pol,
        "policy_id: s\norg_id: o\nname: s\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    sql_classify:\n      field: parameters.sql\n      dialect: postgres\n      require:\n        no_dynamic_sql: true\n",
    )
    .unwrap();
    let j = run_tg_hook(
        &["-policy", sql_pol.to_str().unwrap()],
        r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(j["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("policies/sql/postgres.yaml"));

    // Hard-deny on a plug-in without a program, without -fail-closed.
    let plugin_pol = tmp.join("plugin.yaml");
    fs::write(
        &plugin_pol,
        "schema_version: 2\npolicy_id: l\norg_id: o\nname: l\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    plugin: {name: absent, fields: [parameters.command]}\n",
    )
    .unwrap();
    let j = run_tg_hook(
        &["-policy", plugin_pol.to_str().unwrap()],
        r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
    );
    assert_eq!(j["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(j["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("install.yaml"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn a_limit_never_lets_a_call_pass() {
    let tmp = std::env::temp_dir().join(format!("tg-limit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let policy = |name: &str, mode: &str, version: &str, pattern: &str| {
        let path = tmp.join(name);
        let rule = "name: r\n  rule_type: t\n  effect: deny\n  conditions: {field: parameters.command, operator:";
        let text = format!("policy_id: p\norg_id: o\nname: p\nversion: {version}\nmode: {mode}\nscope: {{intentionally_global: true}}\nrules:\n- rule_id: a\n  {rule} contains, value: secret}}\n- rule_id: b\n  {rule} regex, value: '{pattern}'}}\n");
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let answer = |args: &[&str], input: &str| {
        run_tg_hook(args, input)["hookSpecificOutput"]["permissionDecision"].clone()
    };
    let call = |command: &str, more: &str| {
        format!(r#"{{"tool_name":"Bash","tool_input":{{"command":"{command}"{more}}}}}"#)
    };
    let good = policy("good.yaml", "enforcement", "1", "x[^z]{0,900}y");
    let watch = policy("watch.yaml", "shadow", "1", "x[^z]{0,900}y");
    // A draft does not block a call, so it does not count at a limit either.
    let drafts = tmp.join("drafts");
    fs::create_dir_all(&drafts).unwrap();
    let text = fs::read_to_string(&good).unwrap();
    let draft = text.replace("policy_id: p", "policy_id: draft\nstatus: draft");
    fs::write(drafts.join("draft.yaml"), draft).unwrap();
    fs::copy(&watch, drafts.join("watch.yaml")).unwrap();
    let drafts = drafts.to_str().unwrap();
    let plain = call("secret", "");
    let size = (1 << 20) + 1 - plain.len();
    for input in [
        plain.clone() + &" ".repeat(size),
        call(
            "secret",
            &format!(r#","deep":{}{}"#, "[".repeat(600), "]".repeat(600)),
        ),
        call(&"x".repeat(1_000_000), ""),
    ] {
        assert_eq!(answer(&["-policy", &good], &input), "deny");
        assert_eq!(
            answer(&["-policy", &good, "-mode", "shadow"], &input),
            "deny"
        );
        assert_eq!(answer(&["-policy", &watch], &input), "allow");
        assert_eq!(answer(&["-policy", &watch, "-fail-closed"], &input), "deny");
        assert_eq!(answer(&["-policy-dir", drafts], &input), "allow");
    }
    assert_eq!(answer(&["-policy", &good], &plain), "deny");
    assert_eq!(answer(&["-policy", &good], &call("ls", "")), "allow");

    // 0.8.1 loads these policies.
    let wide = "a{1000}".repeat(300);
    let nested = "(?:a|".repeat(1001) + "b" + &")".repeat(1001);
    for refused in [
        policy("version.yaml", "enforcement", "-1", "x"),
        policy("wide.yaml", "enforcement", "1", &wide),
        policy("nested.yaml", "enforcement", "1", &nested),
    ] {
        assert_eq!(answer(&["-policy", &refused], &call("ls", "")), "deny");
        let lint = Command::new(tg_bin())
            .args(["lint", "-policy", &refused])
            .output()
            .unwrap();
        assert_ne!(lint.status.code(), Some(0));
    }

    let watch = policy("wide-watch.yaml", "shadow", "1", &wide);
    assert_eq!(answer(&["-policy", &watch], &plain), "allow");

    // Protected paths count without a policy, also for a call that reaches a limit.
    let secret = tmp.join("secret");
    let secret = secret.to_str().unwrap();
    let write = |more: &str| {
        format!(r#"{{"tool_name":"Write","tool_input":{{"file_path":{secret:?}{more}}}}}"#)
    };
    let size = (1 << 20) + 1 - write("").len();
    for input in [
        write(""),
        write("") + &" ".repeat(size),
        write(&format!(
            r#","deep":{}{}"#,
            "[".repeat(600),
            "]".repeat(600)
        )),
    ] {
        assert_eq!(answer(&["-protect-path", secret], &input), "deny");
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn point4_exact_081_parity() {
    let tmp = std::env::temp_dir().join(format!("tg-p4-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let real_safe = tmp.join("real_safe");
    let real_denied = tmp.join("real_denied");
    fs::create_dir_all(real_safe.join("sub")).unwrap();
    fs::create_dir_all(&real_denied).unwrap();
    fs::write(real_safe.join("ok.txt"), "ok").unwrap();
    fs::write(real_denied.join("secret.txt"), "secret").unwrap();
    let link_safe = tmp.join("link_safe");
    let link_denied = tmp.join("link_denied");
    let escape_link = real_safe.join("escape");
    symlink(&real_safe, &link_safe).unwrap();
    symlink(&real_denied, &link_denied).unwrap();
    symlink(&real_denied, &escape_link).unwrap();

    // Only Antigravity maps alternate parameter names.
    let alias_yaml = r#"
policy_id: alias-test
org_id: o
name: alias-test
version: 1
status: approved
mode: enforcement
scope:
  intentionally_global: true
rules:
  - rule_id: cmd
    name: cmd
    rule_type: t
    effect: deny
    conditions:
      field: parameters.command
      operator: eq
      value: boom
  - rule_id: fp
    name: fp
    rule_type: t
    effect: deny
    conditions:
      field: parameters.file_path
      operator: eq
      value: /etc/passwd
  - rule_id: ct
    name: ct
    rule_type: t
    effect: deny
    conditions:
      field: parameters.content
      operator: contains
      value: SECRET
"#;
    let pol = parse_policy_str(alias_yaml, "alias.yaml").unwrap();
    let eng = Engine::open(compile(&[pol], &[], &Settings::default(), true).unwrap()).unwrap();
    for agent in ["claude", "codex", "compat"] {
        for body in [
            r#"{"tool_name":"Bash","tool_input":{"cmd":"boom"}}"#,
            r#"{"tool_name":"Bash","tool_input":{"CommandLine":"boom"}}"#,
            r#"{"tool_name":"Write","tool_input":{"path":"/etc/passwd"}}"#,
            r#"{"tool_name":"Write","tool_input":{"text":"SECRET"}}"#,
        ] {
            let out = eng
                .decide(agent, body.as_bytes(), Mode::Enforcement)
                .unwrap();
            assert_eq!(
                out.action_taken,
                ActionTaken::Allowed,
                "{agent} must not alias {body}"
            );
        }
        let out = eng
            .decide(
                agent,
                br#"{"tool_name":"Bash","tool_input":{"command":"boom"}}"#,
                Mode::Enforcement,
            )
            .unwrap();
        assert_eq!(out.action_taken, ActionTaken::Denied);
    }
    for body in [
        r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"boom"}}}"#,
        r#"{"toolCall":{"name":"write_file","args":{"Path":"/etc/passwd"}}}"#,
        r#"{"toolCall":{"name":"write_file","args":{"TargetFile":"/etc/passwd"}}}"#,
        r#"{"toolCall":{"name":"write_file","args":{"Content":"SECRET"}}}"#,
    ] {
        let out = eng
            .decide("antigravity", body.as_bytes(), Mode::Enforcement)
            .unwrap();
        assert_eq!(
            out.action_taken,
            ActionTaken::Denied,
            "antigravity must alias {body}"
        );
    }
    for body in [
        r#"{"toolCall":{"name":"run_command","args":{"cmdline":"boom"}}}"#,
        r#"{"toolCall":{"name":"write_file","args":{"filePath":"/etc/passwd"}}}"#,
        r#"{"toolCall":{"name":"write_file","args":{"text":"SECRET"}}}"#,
    ] {
        let out = eng
            .decide("antigravity", body.as_bytes(), Mode::Enforcement)
            .unwrap();
        assert_eq!(
            out.action_taken,
            ActionTaken::Allowed,
            "antigravity must not alias {body}"
        );
    }

    // 2. TG_X_WHOLE for int envelope fields.
    let whole_yaml = r#"
policy_id: whole-test
org_id: o
name: whole-test
version: 1
status: approved
mode: enforcement
scope:
  intentionally_global: true
rules:
  - rule_id: turn
    name: turn
    rule_type: t
    effect: deny
    conditions:
      field: turn_number
      operator: eq
      value: "1000000"
  - rule_id: orders
    name: orders
    rule_type: t
    effect: deny
    conditions:
      field: context.verified.customer_order_count
      operator: eq
      value: "2000000"
  - rule_id: sess
    name: sess
    rule_type: t
    effect: deny
    conditions:
      field: context.session_state.actions_in_session
      operator: eq
      value: "3000000"
"#;
    let pol = parse_policy_str(whole_yaml, "whole.yaml").unwrap();
    let eng = Engine::open(compile(&[pol], &[], &Settings::default(), true).unwrap()).unwrap();
    let out = eng
        .decide(
            "envelope",
            br#"{"tool_name":"t","turn_number":1000000}"#,
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    for bad in [
        br#"{"tool_name":"t","turn_number":1.5}"#.as_slice(),
        br#"{"tool_name":"t","turn_number":1e2}"#.as_slice(),
        br#"{"tool_name":"t","context":{"verified":{"customer_order_count":2.5}}}"#.as_slice(),
        br#"{"tool_name":"t","context":{"session_state":{"actions_in_session":3.1}}}"#.as_slice(),
    ] {
        assert!(
            eng.decide("envelope", bad, Mode::Enforcement).is_err(),
            "non-whole int field must be rejected as unreadable JSON"
        );
    }

    // 3. path_classify with resolve_symlinks on relative paths (denied, allowed, resolve-failure-only).
    let pc_deny_yaml = format!(
        "policy_id: pc-deny\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    path_classify:\n      field: parameters.path\n      require:\n        clean_first: true\n        resolve_symlinks: true\n        denied_canonical_prefixes: [{:?}]\n",
        real_denied.to_string_lossy()
    );
    let eng_pcd = Engine::open(
        compile(
            &[parse_policy_str(&pc_deny_yaml, "pcd.yaml").unwrap()],
            &[],
            &Settings::default(),
            true,
        )
        .unwrap(),
    )
    .unwrap();
    let out = eng_pcd
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "read",
                "cwd": tmp.to_string_lossy(),
                "parameters": {"path": "link_denied/secret.txt"}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    let out = eng_pcd
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "read",
                "cwd": tmp.to_string_lossy(),
                "parameters": {"path": "link_safe/ok.txt"}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Allowed);

    // Resolve-failure-only on relative path.
    let pc_fail_yaml = "policy_id: pc-fail\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    path_classify:\n      field: parameters.path\n      require:\n        clean_first: true\n        resolve_symlinks: true\n        deny_on_resolve_failure: true\n";
    let eng_pcf = Engine::open(
        compile(
            &[parse_policy_str(pc_fail_yaml, "pcf.yaml").unwrap()],
            &[],
            &Settings::default(),
            true,
        )
        .unwrap(),
    )
    .unwrap();
    let out = eng_pcf
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "read",
                "cwd": tmp.to_string_lossy(),
                "parameters": {"path": "does_not_exist"}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);
    let out = eng_pcf
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "read",
                "cwd": tmp.to_string_lossy(),
                "parameters": {"path": "link_safe/ok.txt"}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Allowed);

    // 4. write_classify resolves absolute allowed_path_prefixes at compile time; path_classify does not.
    let wc_yaml = format!(
        "policy_id: wc-allow\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    write_classify:\n      require:\n        allowed_path_prefixes: [{:?}]\n        resolve_symlinks: true\n",
        link_safe.join("sub").to_string_lossy()
    );
    let eng_wc = Engine::open(
        compile(
            &[parse_policy_str(&wc_yaml, "wc.yaml").unwrap()],
            &[],
            &Settings::default(),
            true,
        )
        .unwrap(),
    )
    .unwrap();
    let out = eng_wc
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "write",
                "parameters": {"file_path": link_safe.join("sub/new.txt").to_string_lossy()}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Allowed);
    let out = eng_wc
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "write",
                "parameters": {"file_path": escape_link.join("bad.txt").to_string_lossy()}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);

    // path_classify must NOT resolve allowed_canonical_prefixes at compile time (0.8.1 fires).
    let pc_allow_yaml = format!(
        "policy_id: pc-allow\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    path_classify:\n      field: parameters.path\n      require:\n        clean_first: true\n        resolve_symlinks: true\n        allowed_canonical_prefixes: [{:?}]\n",
        link_safe.to_string_lossy()
    );
    let eng_pca = Engine::open(
        compile(
            &[parse_policy_str(&pc_allow_yaml, "pca.yaml").unwrap()],
            &[],
            &Settings::default(),
            true,
        )
        .unwrap(),
    )
    .unwrap();
    let out = eng_pca
        .decide(
            "envelope",
            serde_json::json!({
                "tool_name": "read",
                "parameters": {"path": link_safe.join("ok.txt").to_string_lossy()}
            })
            .to_string()
            .as_bytes(),
            Mode::Enforcement,
        )
        .unwrap();
    assert_eq!(out.action_taken, ActionTaken::Denied);

    // 5. read_classify, command_classify, secret_classify are rejected as unknown fields.
    for (cls, body) in [
        (
            "read_classify",
            "read_classify:\n      require:\n        denied_path_prefixes: [/etc]",
        ),
        (
            "command_classify",
            "command_classify:\n      field: parameters.command\n      profile: gh_read",
        ),
        (
            "secret_classify",
            "secret_classify:\n      field: parameters.body\n      classes: [generic]",
        ),
    ] {
        let y = format!(
            "policy_id: rm\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    {body}\n"
        );
        let err = parse_policy_str(&y, "rm.yaml").unwrap_err().to_string();
        assert!(
            err.contains("unknown field"),
            "{cls} must fail as unknown field, got: {err}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn open_parts_of_a_protected_folder() {
    let tmp = std::env::temp_dir().join(format!("tg-open-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("own/notes")).unwrap();
    symlink(tmp.join("own"), tmp.join("alias")).unwrap();
    let own = tmp.join("own").to_string_lossy().into_owned();
    let other = tmp.join("other").to_string_lossy().into_owned();
    let decide = |folder: &str, fold: bool, name: &str, params: serde_json::Value| {
        let system = system_policies(
            &Protection {
                paths: vec![other.clone(), format!("{own}/notes/closed")],
                folder: folder.into(),
                open: vec!["notes".into(), "team/*/plans".into()],
                ..Protection::default()
            },
            &[],
        )
        .unwrap();
        let settings = Settings {
            fold_paths: fold,
            ..Settings::default()
        };
        let engine = Engine::open(compile(&[], &system, &settings, true).unwrap()).unwrap();
        eval_envelope(&engine, name, params)
    };
    let write = |folder: &str, fold: bool, path: String| {
        decide(
            folder,
            fold,
            "write",
            serde_json::json!({ "file_path": path }),
        )
    };
    let alias = tmp.join("alias").to_string_lossy().into_owned();
    for folder in [&own, &alias] {
        for name in [&own, &alias] {
            for path in ["notes/x", "team/a/plans/x"] {
                let path = format!("{name}/{path}");
                assert_eq!(
                    write(folder, false, path.clone()),
                    ActionTaken::Allowed,
                    "{path}"
                );
            }
            for path in [
                "x",
                "team/x",
                "notes/../x",
                "team/a/b/plans/x",
                "notes/closed/x",
            ] {
                let path = format!("{name}/{path}");
                assert_eq!(
                    write(folder, false, path.clone()),
                    ActionTaken::Denied,
                    "{path}"
                );
            }
        }
        // Files outside the folder change nothing, protected ones still count.
        let both = |second: &str| {
            decide(
                folder,
                false,
                "bash",
                serde_json::json!({"command": format!("echo a > {own}/notes/x; echo a > {second}")}),
            )
        };
        assert_eq!(both("/tmp/x"), ActionTaken::Allowed);
        assert_eq!(both(&format!("{other}/x")), ActionTaken::Denied);
        assert_eq!(both(&format!("{own}/x")), ActionTaken::Denied);
    }
    // macOS finds the folder under any letter case.
    let upper = tmp.join("OWN/x").to_string_lossy().into_owned();
    if !cfg!(target_os = "macos") {
        assert_eq!(write(&own, false, upper.clone()), ActionTaken::Allowed);
    }
    assert_eq!(write(&own, true, upper), ActionTaken::Denied);
    assert_eq!(
        write(&own, true, format!("{own}/notes/x")),
        ActionTaken::Allowed
    );
    let _ = fs::remove_dir_all(&tmp);
}
