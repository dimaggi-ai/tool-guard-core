use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use tg_policy::format::*;
use tg_policy::pattern::{
    compile_pattern, compile_prog, eval_prog, eval_table, translate_re2, CompiledPattern,
};
use tg_policy::*;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn checksum_test_vectors() {
    assert_eq!(tg_checksum(&[]), 0xd828_a354_3634_b09c);
    assert_eq!(
        tg_checksum(&[0x01, 0x08, 0x0f, 0x16]),
        0x75cb_83f3_d78a_8203
    );
    let data: Vec<u8> = (0..100).map(|i| ((i * 7 + 1) % 256) as u8).collect();
    assert_eq!(tg_checksum(&data), 0x94c7_659e_1a5b_ff01);
}

#[test]
fn strict_yaml_loader_parity_with_081() {
    // Empty / comment-only
    for empty in ["", " \n\t\n", "# comment only\n", "---\n# empty\n"] {
        let err = parse_policy_str(empty, "t.yaml").unwrap_err().to_string();
        assert!(err.contains("empty or comment-only"), "got: {err}");
    }

    // Schema version checks
    assert_eq!(
        parse_policy_str("policy_id: p\nrules: []\n", "t.yaml")
            .unwrap()
            .schema_version,
        1
    );
    assert_eq!(
        parse_policy_str("schema_version: 1\npolicy_id: p\nrules: []\n", "t.yaml")
            .unwrap()
            .schema_version,
        1
    );
    assert_eq!(
        parse_policy_str("schema_version: 1.0\npolicy_id: p\nrules: []\n", "t.yaml")
            .unwrap()
            .schema_version,
        1
    );
    for bad in [
        "schema_version: \"1\"\npolicy_id: p\n",
        "schema_version: yes\npolicy_id: p\n",
        "schema_version: 1.5\npolicy_id: p\n",
    ] {
        let err = parse_policy_str(bad, "t.yaml").unwrap_err().to_string();
        assert!(
            err.contains("must be an unquoted whole number"),
            "got: {err}"
        );
    }
    let err = parse_policy_str(
        "schema_version: 3\npolicy_id: p\ndeep_evaluation:\n  model: x\n",
        "t.yaml",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("unsupported schema_version 3 (supported: 1, 2)"),
        "got: {err}"
    );
    let err = parse_policy_str(
        "schema_version: 2\npolicy_id: p\ndeep_evaluation: {}\n",
        "t.yaml",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("llm_classify") && err.contains("t.yaml"),
        "got: {err}"
    );

    // Removed deep_evaluation
    let err = parse_policy_str("policy_id: p\ndeep_evaluation:\n  model: x\n", "t.yaml")
        .unwrap_err()
        .to_string();
    assert!(err.contains("deep_evaluation"), "got: {err}");
    assert!(err.contains("llm_classify"), "got: {err}");

    // Unknown fields with paths
    let err = parse_policy_str("policy_id: p\nscpoe:\n  tool_names: [run]\n", "t.yaml")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unknown field \"scpoe\" at scpoe"),
        "got: {err}"
    );

    let err = parse_policy_str(
        "policy_id: p\nrules:\n  - conditions:\n      operatr: eq\n",
        "t.yaml",
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("unknown field \"operatr\" at rules[0].conditions.operatr"),
        "got: {err}"
    );

    // Duplicate mapping keys are rejected
    let err = parse_policy_str("policy_id: a\npolicy_id: b\nrules: []\n", "t.yaml")
        .unwrap_err()
        .to_string();
    assert!(!err.is_empty());

    // Multi-document YAML rejected, trailing bare --- allowed
    let err = parse_policy_str("policy_id: a\n---\npolicy_id: b\n", "t.yaml")
        .unwrap_err()
        .to_string();
    assert!(err.contains("exactly one YAML document"), "got: {err}");
    assert!(parse_policy_str("policy_id: a\nrules: []\n---\n", "t.yaml").is_ok());
    assert!(parse_policy_str("policy_id: a\nrules: []\n---\n# comment\n", "t.yaml").is_ok());

    // YAML 1.2: yes/no are strings, not bools
    let pol = parse_policy_str(
        "policy_id: yes\nname: no\nrules:\n  - rule_id: r1\n    conditions:\n      field: parameters.flag\n      operator: eq\n      value: yes\n    effect: deny\n",
        "t.yaml",
    )
    .unwrap();
    assert_eq!(pol.policy_id, "yes");
    assert_eq!(pol.name, "no");
    assert_eq!(
        pol.rules[0].conditions.value,
        Some(Value::String("yes".into()))
    );

    // Blank policy_id rejected
    assert!(parse_policy_str("policy_id: \"   \"\nrules: []\n", "t.yaml").is_err());

    // Classifier under `not` rejected by validate_policy
    let pol = parse_policy_str(
        "policy_id: p\nrules:\n  - rule_id: r1\n    conditions:\n      not:\n        path_classify:\n          field: parameters.path\n          require:\n            clean_first: true\n    effect: deny\n",
        "t.yaml",
    )
    .unwrap();
    assert!(validate_policy(&pol).is_err());
}

#[test]
fn go_re2_edge_cases_table_and_prog() {
    // Must match both TABLE and PROG and match Go regexp.Compile semantics.
    let match_cases: &[(&str, &str, bool)] = &[
        // (?i)\w and (?i)\W with U+017F (long s) and U+212A (Kelvin K)
        (r"(?i)\w", "\u{017f}", true),
        (r"(?i)\w", "\u{212a}", true),
        (r"(?i)\w", "a", true),
        (r"(?i)\w", "!", false),
        (r"(?i)\W", "\u{017f}", false),
        (r"(?i)\W", "\u{212a}", false),
        (r"(?i)\W", "a", false),
        (r"(?i)\W", "!", true),
        (r"\w", "\u{017f}", false),
        (r"\w", "\u{212a}", false),
        // [[:word:]]
        (r"[[:word:]]", "a", true),
        (r"[[:word:]]", "\u{017f}", false),
        (r"(?i)[[:word:]]", "\u{017f}", true),
        (r"(?i)[[:word:]]", "\u{212a}", true),
        // \Q...\E including unclosed \Q
        (r"\Q[a-z]\E", "[a-z]", true),
        (r"\Q[a-z]\E", "a", false),
        (r"\Qabc.def", "abc.def", true),
        (r"\Qabc.def", "abcXdef", false),
        // Octal escapes
        (r"\101", "A", true),
        (r"\0", "\0", true),
        (r"\07", "\x07", true),
        (r"\377", "\u{00ff}", true),
        (r"\400", "\u{0100}", true),
        (r"[\101-\103]", "B", true),
        // Literal { and a{,3}
        (r"{foo}", "{foo}", true),
        (r"a{", "a{", true),
        (r"a{,3}", "a{,3}", true),
        (r"a{,3}", "aa", false),
        (r"a{1,2", "a{1,2", true),
        (r"a{1,a}", "a{1,a}", true),
        // \z and $ without (?m) vs (?m)$
        (r"a\z", "a", true),
        (r"a\z", "a\n", false),
        (r"a$", "a", true),
        (r"a$", "a\n", false),
        (r"(?m)a$", "a\n", true),
        (r"(?m)a$", "a\r\n", false),
        // \pL and \p{...}
        (r"\pL", "é", true),
        (r"\pL", "5", false),
        (r"\p{Latin}", "é", true),
        (r"\p{Latin}", "ж", false),
        (r"\p{ASCII}", "a", true),
        (r"\p{ASCII}", "é", false),
        // Literal & and ~ inside [...] (in Go, [a-z&&[^c]] is [a-z&[^c] followed by literal ']')
        (r"[a-z&&[^c]]", "&]", true),
        (r"[a-z&&[^c]]", "c]", true),
        (r"[a-z&&[^c]]", "&", false),
        (r"[\d-a]", "-", true),
        // Word boundary on non-ASCII (Go RE2 uses ASCII \b/\B)
        (r"\B", "aéa", false),
        (r"\bfoo\b", "foo", true),
        (r"\bfoo\b", "foobar", false),
    ];

    for &(pat, text, expect) in match_cases {
        let normal = compile_pattern(pat, false).expect(pat);
        let got_normal = match &normal {
            CompiledPattern::Table(t) => eval_table(t, text.as_bytes()),
            CompiledPattern::Prog(p) => eval_prog(p, text.as_bytes()),
        };
        let prog = compile_prog(pat).expect(pat);
        assert_eq!(
            got_normal, expect,
            "normal mismatch for {pat:?} on {text:?}"
        );
        assert_eq!(
            eval_prog(&prog, text.as_bytes()),
            expect,
            "PROG mismatch for {pat:?} on {text:?}"
        );
    }

    // Patterns Go regexp.Compile refuses MUST be refused.
    let bad_pats = [
        r"(?x)a b",
        r"(?u)a",
        r"(?R)a",
        r"\Z",
        r"[\Qa-z\E]",
        r"a{2,1}",
        r"a{1001}",
        r"\p{Emoji}",
        r"\p{Alphabetic}",
        r"\p{White_Space}",
        r"[a-\d]",
        r"\8",
        r"(?=a)",
        r"(?!a)",
        r"(?<=a)",
        r"\E",
    ];
    for pat in bad_pats {
        assert!(
            translate_re2(pat).and_then(|_| compile_prog(pat)).is_err(),
            "pattern {pat:?} should be refused (Go refuses it)"
        );
    }
}

#[test]
fn refuses_sql_classify_and_reversibility_with_clear_message() {
    let root = repo_root();
    let sql_pol = parse_policy_str(
        "policy_id: s\norg_id: o\nname: s\nversion: 1\nscope: {intentionally_global: true}\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    sql_classify: {field: parameters.sql, dialect: postgres, require: {no_dynamic_sql: true}}\n",
        "s.yaml",
    )
    .unwrap();
    let err = compile(&[sql_pol], &[], &Settings::default(), false)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("sql_classify") && err.contains("policies/sql/"),
        "expected replacement hint, got: {err}"
    );

    let rev_pol =
        load_file(&root.join("testdata/policy-compat/v0.8.1/irreversibility_floor.yaml")).unwrap();
    let err = compile(&[rev_pol], &[], &Settings::default(), false)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("reversibility"),
        "expected reversibility refusal, got: {err}"
    );
}

/// Logs name the policies by this hash, so it must never change for a file of an earlier release.
#[test]
fn policy_set_hashes_of_earlier_releases() {
    let root = repo_root();
    let list = fs::read_to_string(root.join("testdata/engine/hashes.tsv")).unwrap();
    assert!(list.lines().count() > 60);
    for line in list.lines() {
        let (hash, path) = line.split_once('\t').unwrap();
        let policy = load_file(&root.join(path)).unwrap_or_else(|e| panic!("load {path}: {e}"));
        assert_eq!(policy_set_hash(&[policy]), hash, "{path}");
    }
}

// These tests inspect records without starting the configured program.
fn plugin_settings() -> Settings {
    Settings {
        plugins: vec![PluginConfig {
            name: "llm-classify".into(),
            path: "/opt/test/classifier".into(),
            sha256: "0".repeat(64),
            env: Vec::new(),
            time_ms: 500,
            max_output: 65536,
        }],
        ..Settings::default()
    }
}

#[test]
fn compile_all_supported_policies_normal_and_quick_and_validate_format() {
    let root = repo_root();
    let paths: Vec<PathBuf> = vec![
        root.join("policies/coding_agent_context_files.yaml"),
        root.join("policies/coding_agent_egress.yaml"),
        root.join("policies/coding_agent_writes.yaml"),
        root.join("policies/llm_token_spend_guard.yaml"),
        root.join("policies/refund_cap.yaml"),
        root.join("policies/refund_cap_strict.yaml"),
        root.join("policies/refund_velocity_cap.yaml"),
        root.join("policies/sql/in_shell.yaml"),
        root.join("policies/sql/mysql.yaml"),
        root.join("policies/sql/postgres.yaml"),
        root.join("policies/sql/sqlite.yaml"),
        root.join("policies/sql/sqlserver.yaml"),
        root.join("examples/business-ops/policies/data_export_guard.yaml"),
        root.join("examples/business-ops/policies/mass_communication_guard.yaml"),
        root.join("examples/business-ops/policies/support_credit_guard.yaml"),
        root.join("examples/content-gen/policies/audio_gen_guard.yaml"),
        root.join("examples/content-gen/policies/image_gen_guard.yaml"),
        root.join("examples/content-gen/policies/text_gen_guard.yaml"),
        root.join("examples/finance-cfo/policies/expense_velocity_guard.yaml"),
        root.join("examples/finance-cfo/policies/purchase_guard.yaml"),
        root.join("examples/finance-cfo/policies/wire_transfer_guard.yaml"),
        root.join("examples/postgres-attack/policies/os-protect.yaml"),
        root.join("examples/sample-app/policies/refund_cap_strict.yaml"),
        root.join("testdata/conformance/fixtures/operator_matrix.yaml"),
        root.join("testdata/conformance/fixtures/refund_cap_shadow.yaml"),
        root.join("testdata/conformance/fixtures/refund_cap_shadow_corpus.yaml"),
    ];
    let mut base_settings = Settings::default();
    base_settings.plugins.push(PluginConfig {
        name: "llm-classify".to_string(),
        path: "/opt/tool-guard/llm-classify".to_string(),
        sha256: "a".repeat(64),
        env: vec!["TYPESAFE_API_KEY".to_string(), "path".to_string()],
        time_ms: 8000,
        max_output: 65536,
    });
    for path in &paths {
        let pol = load_file(path).unwrap_or_else(|e| panic!("load {}: {e}", path.display()));
        for quick in [false, true] {
            let bytes = compile(std::slice::from_ref(&pol), &[], &base_settings, quick)
                .unwrap_or_else(|e| panic!("compile {} (quick={quick}): {e}", path.display()));
            let view = ParsedFile::open(&bytes)
                .unwrap_or_else(|e| panic!("open {} (quick={quick}): {e}", path.display()));
            if quick {
                assert_eq!(view.sections[TG_S_TABLES].count, 0);
            }
            let dump = view.dump().unwrap();
            assert!(dump.contains("TGP2 "));
        }
    }
}

#[test]
fn parse_go_float_matches_contract() {
    use tg_policy::yaml_load::parse_go_float;
    assert_eq!(parse_go_float(" 1_000 "), Some(1000.0));
    assert_eq!(parse_go_float("0x1p-2"), Some(0.25));
    assert_eq!(parse_go_float("0x_1p0"), Some(1.0));
    assert_eq!(parse_go_float("inf"), Some(f64::INFINITY));
    assert_eq!(parse_go_float("Infinity"), Some(f64::INFINITY));
    assert_eq!(parse_go_float("-inf"), Some(f64::NEG_INFINITY));
    assert!(parse_go_float("nan").unwrap().is_nan());
    assert_eq!(parse_go_float("+5"), Some(5.0));
    assert_eq!(parse_go_float(".5"), Some(0.5));
    assert_eq!(parse_go_float("5."), Some(5.0));
    assert_eq!(parse_go_float("1e5"), Some(1e5));
    for bad in ["0x10", "1E+400", "0b1", "1__0", "_1", "1e", ""] {
        assert!(parse_go_float(bad).is_none(), "should reject {bad:?}");
    }
}

#[test]
fn format_2_features_agents_leaves_log_fragments_and_corruption_checks() {
    let root = repo_root();
    let p_ops =
        load_file(&root.join("testdata/conformance/fixtures/operator_matrix.yaml")).unwrap();
    let p_os = load_file(&root.join("examples/postgres-attack/policies/os-protect.yaml")).unwrap();
    let p_eg = load_file(&root.join("policies/coding_agent_egress.yaml")).unwrap();
    let p_wr = load_file(&root.join("policies/coding_agent_writes.yaml")).unwrap();
    let p_im = load_file(&root.join("examples/content-gen/policies/image_gen_guard.yaml")).unwrap();
    let sys = load_file(&root.join("policies/refund_cap.yaml")).unwrap();

    let mut settings = plugin_settings();
    settings.on_allow = OnAllow::Approve;
    settings.log_required = true;
    settings.caller_mode = PolicyMode::Shadow;
    settings.plugins.push(PluginConfig {
        name: "llm-classify".to_string(),
        path: "/opt/tool-guard/llm-classify".to_string(),
        sha256: "b".repeat(64),
        env: vec!["TYPESAFE_API_KEY".to_string(), "path".to_string()],
        time_ms: 8000,
        max_output: 65536,
    });
    let bytes = compile(&[p_ops, p_os, p_eg, p_wr, p_im], &[sys], &settings, false).unwrap();
    let view = ParsedFile::open(&bytes).unwrap();

    // System policy is first and carries TG_POL_SYSTEM.
    assert_eq!(view.word(TG_S_POLICIES, 0, POLICY_WORDS, 6), TG_POL_SYSTEM);
    assert_eq!(view.word(TG_S_POLICIES, 1, POLICY_WORDS, 6), 0);

    // All 5 agents present with envelope first.
    assert_eq!(view.sections[TG_S_AGENTS].count, 5);
    let agent_names: Vec<&str> = (0..5)
        .map(|i| {
            view.check_text(view.text_ref(TG_S_AGENTS, i, AGENT_WORDS, 0), "a")
                .unwrap()
        })
        .collect();
    assert_eq!(
        agent_names,
        vec!["envelope", "claude", "codex", "antigravity", "compat"]
    );
    // All hook agents default empty/missing tool name to "bash" and unknown group to "shell".
    for i in 1..5 {
        let dt = view
            .check_text(view.text_ref(TG_S_AGENTS, i, AGENT_WORDS, 8), "dt")
            .unwrap();
        let dg = view
            .check_text(view.text_ref(TG_S_AGENTS, i, AGENT_WORDS, 10), "dg")
            .unwrap();
        assert_eq!(dt, "bash", "agent {i} default_tool");
        assert_eq!(dg, "shell", "agent {i} default_group");
    }
    // compat agent uses allow_approve and exact 10-entry 0.8.1 tool table.
    let compat_tools = view.range_ref(TG_S_AGENTS, 4, AGENT_WORDS, 12);
    assert_eq!(compat_tools.count, 10);
    let compat_allow = view
        .check_text(
            view.text_ref(TG_S_AGENTS, 4, AGENT_WORDS, 16),
            "compat_allow",
        )
        .unwrap();
    assert!(compat_allow.contains("\"permissionDecision\":\"allow\""));

    // Verify all 10 leaf kinds are exercised across the compiled set.
    let mut kinds = std::collections::HashSet::new();
    for i in 0..view.sections[TG_S_LEAVES].count {
        kinds.insert(view.word(TG_S_LEAVES, i, LEAF_WORDS, 0));
    }
    for k in [
        TG_L_SCAN,
        TG_L_CMP,
        TG_L_CMP_FIELD,
        TG_L_IN,
        TG_L_EXISTS,
        TG_L_TYPE,
        TG_L_SIZE,
        TG_L_COUNT,
        TG_L_PATH,
        TG_L_PLUGIN,
    ] {
        assert!(kinds.contains(&k), "missing leaf kind {k}");
    }

    // Verify log_head + true + log_mid + detail + "\"}" is valid canonical JSON.
    for r in 0..view.sections[TG_S_RULES].count {
        let lh = view
            .check_text(view.text_ref(TG_S_RULES, r, RULE_WORDS, 8), "lh")
            .unwrap();
        let lm = view
            .check_text(view.text_ref(TG_S_RULES, r, RULE_WORDS, 10), "lm")
            .unwrap();
        let lc = view
            .check_text(view.text_ref(TG_S_RULES, r, RULE_WORDS, 12), "lc")
            .unwrap();
        assert!(lm.contains(lc));
        let full = format!("{lh}true{lm}sample\"}}");
        let parsed: serde_json::Value = serde_json::from_str(&full).expect(&full);
        assert_eq!(parsed["matched"], true);
    }

    // Corruption checks: flipping any byte in payload must fail checksum/digest.
    let mut bad_ck = bytes.clone();
    bad_ck[HEADER_BYTES] ^= 1;
    assert!(ParsedFile::open(&bad_ck).is_err());

    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(ParsedFile::open(&bad_magic).is_err());

    let mut trunc = bytes.clone();
    trunc.truncate(HEADER_BYTES - 4);
    assert!(ParsedFile::open(&trunc).is_err());
}

#[test]
fn contract_2729b94_node_types_antigravity_and_real_agent_inputs() {
    let root = repo_root();
    let pol = load_file(&root.join("policies/coding_agent_writes.yaml")).unwrap();

    // Default OnAsk::Deny -> antigravity ask emits deny with "A person has to approve this: "
    let bytes_default =
        compile(std::slice::from_ref(&pol), &[], &Settings::default(), false).unwrap();
    let view_default = ParsedFile::open(&bytes_default).unwrap();
    let agy_ask_head = view_default
        .check_text(
            view_default.text_ref(TG_S_AGENTS, 3, AGENT_WORDS, 16 + ANSWER_WORDS),
            "ask_head",
        )
        .unwrap();
    let agy_ask_code = view_default.word(TG_S_AGENTS, 3, AGENT_WORDS, 16 + ANSWER_WORDS + 5);
    assert_eq!(
        agy_ask_head,
        "{\"decision\":\"deny\",\"reason\":\"A person has to approve this: "
    );
    assert_eq!(agy_ask_code, 0);

    // OnAsk::Ask -> antigravity ask emits JSON "ask" with exit code 0
    let s_ask = Settings {
        on_ask: OnAsk::Ask,
        ..Settings::default()
    };
    let bytes_ask = compile(std::slice::from_ref(&pol), &[], &s_ask, false).unwrap();
    let view_ask = ParsedFile::open(&bytes_ask).unwrap();
    let agy_ask_head2 = view_ask
        .check_text(
            view_ask.text_ref(TG_S_AGENTS, 3, AGENT_WORDS, 16 + ANSWER_WORDS),
            "ask_head",
        )
        .unwrap();
    assert_eq!(agy_ask_head2, "{\"decision\":\"ask\",\"reason\":\"");

    // Check TG_N_TYPES masks on envelope and hook agents
    let find_child = |v: &ParsedFile, parent: u32, key: &str| -> Option<u32> {
        let mut cur = v.word(TG_S_NODES, parent, NODE_WORDS, 3);
        while cur != TG_NONE {
            let k = v
                .check_text(v.text_ref(TG_S_NODES, cur, NODE_WORDS, 0), "k")
                .unwrap();
            if k == key {
                return Some(cur);
            }
            cur = v.word(TG_S_NODES, cur, NODE_WORDS, 4);
        }
        None
    };

    let env_root = view_default.word(TG_S_AGENTS, 0, AGENT_WORDS, 14);
    let n_turn = find_child(&view_default, env_root, "turn_number").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, n_turn, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_NUMBER
    );
    let n_tls = find_child(&view_default, env_root, "tls_verified").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, n_tls, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_BOOL
    );
    let n_params = find_child(&view_default, env_root, "parameters").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, n_params, NODE_WORDS, 2) >> TG_N_TYPES,
        0
    );
    let n_ctx = find_child(&view_default, env_root, "context").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, n_ctx, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_OBJECT
    );
    let n_asup = find_child(&view_default, n_ctx, "agent_supplied");
    if let Some(n) = n_asup {
        assert_eq!(
            view_default.word(TG_S_NODES, n, NODE_WORDS, 2) >> TG_N_TYPES,
            0
        );
    }

    let claude_root = view_default.word(TG_S_AGENTS, 1, AGENT_WORDS, 14);
    let cn_tool = find_child(&view_default, claude_root, "tool_name").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, cn_tool, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_TEXT
    );
    let cn_in = find_child(&view_default, claude_root, "tool_input").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, cn_in, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_OBJECT | TG_T_NULL
    );

    let agy_root = view_default.word(TG_S_AGENTS, 3, AGENT_WORDS, 14);
    let an_tc = find_child(&view_default, agy_root, "toolCall").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, an_tc, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_OBJECT | TG_T_NULL
    );
    let an_name = find_child(&view_default, an_tc, "name").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, an_name, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_TEXT
    );
    let an_args = find_child(&view_default, an_tc, "args").unwrap();
    assert_eq!(
        view_default.word(TG_S_NODES, an_args, NODE_WORDS, 2) >> TG_N_TYPES,
        TG_T_OBJECT | TG_T_NULL
    );
    assert!(find_child(&view_default, an_args, "Path").is_some());
    assert!(find_child(&view_default, an_args, "Content").is_some());

    // Verify all 6 real captured inputs in testdata/engine/agents/ are valid JSON objects.
    for fn_name in [
        "agy-shell.json",
        "agy-write_file.json",
        "claude-shell.json",
        "claude-Write.json",
        "codex-Bash.json",
        "codex-apply_patch.json",
    ] {
        let raw = fs::read_to_string(root.join("testdata/engine/agents").join(fn_name)).unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(val.is_object(), "{fn_name} must be a JSON object");
    }
}

#[test]
fn go_re2_case_fold_char_classes_match_go() {
    // Verified directly against Go regexp.MustCompile
    let chars = [
        "a", "k", "K", "s", "S", "\u{017f}", "\u{212a}", "!", " ", "0",
    ];
    let matrix: &[(&str, [u8; 10])] = &[
        (r"(?i)[\W]", [0, 0, 0, 0, 0, 0, 0, 1, 1, 0]),
        (r"(?i)[^\W]", [1, 1, 1, 1, 1, 1, 1, 0, 0, 1]),
        (r"(?i)[^\w]", [0, 0, 0, 0, 0, 0, 0, 1, 1, 0]),
        (r"(?i)[^k]", [1, 0, 0, 1, 1, 1, 0, 1, 1, 1]),
        (r"(?i)[\Wk]", [0, 1, 1, 0, 0, 0, 1, 1, 1, 0]),
        (r"(?i)[[:^lower:]]", [0, 0, 0, 0, 0, 0, 0, 1, 1, 1]),
        (r"(?i)[[:upper:]]", [1, 1, 1, 1, 1, 1, 1, 0, 0, 0]),
        (r"(?i)[^\p{Lu}]", [0, 0, 0, 0, 0, 0, 0, 1, 1, 1]),
        (r"(?i)\p{^Greek}", [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
        (r"(?i)[^a-z]", [0, 0, 0, 0, 0, 0, 0, 1, 1, 1]),
        (r"(?i)[\S]", [1, 1, 1, 1, 1, 1, 1, 1, 0, 1]),
        (r"(?i)[^\S]", [0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
    ];
    for &(pat, expected) in matrix {
        let normal = compile_pattern(pat, false).expect(pat);
        let prog = compile_prog(pat).expect(pat);
        for (i, ch) in chars.iter().enumerate() {
            let exp = expected[i] != 0;
            let got_n = match &normal {
                CompiledPattern::Table(t) => eval_table(t, ch.as_bytes()),
                CompiledPattern::Prog(p) => eval_prog(p, ch.as_bytes()),
            };
            let got_p = eval_prog(&prog, ch.as_bytes());
            assert_eq!(got_n, exp, "normal mismatch {pat} on {ch:?}");
            assert_eq!(got_p, exp, "prog mismatch {pat} on {ch:?}");
        }
    }
}

#[test]
fn yaml_v3_parity_scalars_tags_and_forms() {
    use tg_policy::domain::Value;
    use tg_policy::hash::policy_set_hash;
    let load_str = parse_policy_str;

    let wrap = |body: &str| {
        format!(
            "policy_id: p1\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    field: parameters.x\n    operator: eq\n    value: {body}\n"
        )
    };

    // Explicit tags, binary/octal/hex/underscore ints, overflow float -> string, timestamps, merge keys, BOM.
    let p_tag_int = load_str(
        "\u{feff}---\npolicy_id: p1\norg_id: o\nname: n\nversion: !!int \"1\"\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    field: parameters.x\n    operator: eq\n    value: !!str 5\n...\n",
        "tag.yaml",
    )
    .unwrap();
    assert_eq!(p_tag_int.version, 1);
    assert_eq!(
        p_tag_int.rules[0].conditions.value,
        Some(Value::String("5".into()))
    );

    let p_folded_tag = load_str(
        "policy_id: p1\norg_id: o\nname: n\nversion: !!int >-\n  2\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    field: parameters.x\n    operator: eq\n    value: !!float \"1.5\"\n",
        "folded.yaml",
    )
    .unwrap();
    assert_eq!(p_folded_tag.version, 2);
    assert_eq!(
        p_folded_tag.rules[0].conditions.value,
        Some(Value::Float(1.5))
    );

    let p_bool_null = load_str(&wrap("!!bool \"true\""), "b.yaml").unwrap();
    assert_eq!(
        p_bool_null.rules[0].conditions.value,
        Some(Value::Bool(true))
    );
    let p_null = load_str(&wrap("!!null \"\""), "n.yaml").unwrap();
    assert_eq!(p_null.rules[0].conditions.value, Some(Value::Null));

    // Numeric forms
    for (raw, want) in [
        ("0b101", 5.0),
        ("-0b101", -5.0),
        ("0o17", 15.0),
        ("0777", 511.0),
        ("1_000", 1000.0),
        ("0x_1F", 31.0),
        ("9007199254740993", 9007199254740992.0_f64),
        ("18446744073709551616", 18446744073709551616.0_f64),
    ] {
        let p = load_str(&wrap(raw), raw).unwrap();
        assert_eq!(
            p.rules[0].conditions.value,
            Some(Value::Float(want)),
            "raw={raw}"
        );
    }

    // Overflow float stays string (matching yaml.v3 resolve)
    for raw in ["1e400", "-1e400", "yes", "no", "on", "off"] {
        let p = load_str(&wrap(raw), raw).unwrap();
        assert_eq!(
            p.rules[0].conditions.value,
            Some(Value::String(raw.into())),
            "raw={raw}"
        );
    }

    // Timestamps normalize to Go RFC3339Nano JSON strings
    for (raw, want) in [
        ("2026-01-02", "2026-01-02T00:00:00Z"),
        ("2026-01-02T03:04:05Z", "2026-01-02T03:04:05Z"),
        ("2026-01-02T3:04:05+00:00", "2026-01-02T03:04:05Z"),
        (
            "2026-01-02T03:04:05.1234567890Z",
            "2026-01-02T03:04:05.123456789Z",
        ),
        (
            "2026-01-02 03:04:05.1234567890",
            "2026-01-02T03:04:05.123456789Z",
        ),
        (
            "2026-01-02 03:04:05.1234567890Z",
            "2026-01-02 03:04:05.1234567890Z",
        ),
    ] {
        let p = load_str(&wrap(raw), raw).unwrap();
        assert_eq!(
            p.rules[0].conditions.value,
            Some(Value::String(want.into())),
            "ts={raw}"
        );
    }
    // Invalid timezone offset >= 24h fails JSON marshal in Go -> must fail load
    assert!(load_str(&wrap("2026-01-02T03:04:05+24:00"), "badtz.yaml").is_err());

    // .inf / .nan refused (JSON cannot encode them)
    assert!(load_str(&wrap(".inf"), "inf.yaml").is_err());
    assert!(load_str(&wrap(".nan"), "nan.yaml").is_err());

    // 1e-7 and -3.25e-07 hash identical to explicit 1e-7 / -3.25e-7
    let p_e7a = load_str(&wrap("1e-7"), "a").unwrap();
    let p_e7b = load_str(&wrap("1e-07"), "b").unwrap();
    assert_eq!(policy_set_hash(&[p_e7a]), policy_set_hash(&[p_e7b]));

    // Whole-number field as 1.0 accepted, 1.5 refused
    let p_v10 = load_str(
        "policy_id: p1\norg_id: o\nname: n\nversion: 1.0\nscope:\n  intentionally_global: true\nrules: []\n",
        "v10.yaml",
    )
    .unwrap();
    assert_eq!(p_v10.version, 1);
    assert!(load_str(
        "policy_id: p1\norg_id: o\nname: n\nversion: 1.5\nscope:\n  intentionally_global: true\nrules: []\n",
        "v15.yaml",
    )
    .is_err());

    // Merge key << and anchors/aliases
    let p_merge = load_str(
        "policy_id: p1\norg_id: o\nname: n\nversion: 1\nscope: &sc\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    <<: {field: parameters.x, operator: eq}\n    value: ok\n",
        "merge.yaml",
    )
    .unwrap();
    assert_eq!(p_merge.rules[0].conditions.field, "parameters.x");
    assert_eq!(
        p_merge.rules[0].conditions.value,
        Some(Value::String("ok".into()))
    );

    // Duplicate keys refused
    assert!(load_str(
        "policy_id: p1\npolicy_id: p2\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules: []\n",
        "dup.yaml",
    )
    .is_err());

    // Empty keys `parameters.` and `context.agent_supplied.` are legal field names
    let p_empty_keys = load_str(
        "policy_id: p1\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    or:\n    - field: 'parameters.'\n      operator: eq\n      value: a\n    - field: 'context.agent_supplied.'\n      operator: eq\n      value: b\n",
        "empty_keys.yaml",
    )
    .unwrap();
    let bytes_ek = compile(&[p_empty_keys], &[], &Settings::default(), false).unwrap();
    let view_ek = ParsedFile::open(&bytes_ek).unwrap();
    let find_child_exact = |parent: u32, key: &str, low_flags: u32| -> Option<u32> {
        let mut cur = view_ek.word(TG_S_NODES, parent, NODE_WORDS, 3);
        while cur != TG_NONE {
            let k = view_ek
                .check_text(view_ek.text_ref(TG_S_NODES, cur, NODE_WORDS, 0), "k")
                .unwrap();
            let fl = view_ek.word(TG_S_NODES, cur, NODE_WORDS, 2) & 0xff;
            if k == key && fl == low_flags {
                return Some(cur);
            }
            cur = view_ek.word(TG_S_NODES, cur, NODE_WORDS, 4);
        }
        None
    };
    let env_root = view_ek.word(TG_S_AGENTS, 0, AGENT_WORDS, 14);
    let n_params = find_child_exact(env_root, "parameters", TG_N_FOLD).unwrap();
    let n_empty_p = find_child_exact(n_params, "", 0).unwrap();
    assert!(
        view_ek
            .range_ref(TG_S_NODES, n_empty_p, NODE_WORDS, 5)
            .count
            >= 1
    );
    let n_ctx = find_child_exact(env_root, "context", TG_N_FOLD | TG_N_MERGE).unwrap();
    let n_as = find_child_exact(n_ctx, "agent_supplied", TG_N_FOLD).unwrap();
    let n_empty_as = find_child_exact(n_as, "", 0).unwrap();
    assert!(
        view_ek
            .range_ref(TG_S_NODES, n_empty_as, NODE_WORDS, 5)
            .count
            >= 1
    );

    // Duplicate RE2 named capture groups compile cleanly (matching Go RE2).
    let dup_pat = r"(?:(?P<n>a))+?(?:(?P<n>a)|[[a])";
    let compiled = compile_pattern(dup_pat, false).expect("duplicate named group");
    assert!(match &compiled {
        CompiledPattern::Table(t) => eval_table(t, b"aa"),
        CompiledPattern::Prog(p) => eval_prog(p, b"aa"),
    });
    assert!(eval_prog(&compile_prog(dup_pat).unwrap(), b"aa"));

    // path_classify cleans leading-'/' prefixes even when clean_first is false.
    let p_clean_pfx = load_str(
        "policy_id: p1\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    path_classify:\n      field: parameters.path\n      require:\n        denied_canonical_prefixes: ['/srv//data/../data']\n",
        "pfx.yaml",
    )
    .unwrap();
    let bytes_pfx = compile(&[p_clean_pfx], &[], &Settings::default(), false).unwrap();
    let view_pfx = ParsedFile::open(&bytes_pfx).unwrap();
    let mut found_cleaned = false;
    for i in 0..view_pfx.sections[TG_S_CONSTS].count {
        let s = view_pfx
            .check_text(view_pfx.text_ref(TG_S_CONSTS, i, CONST_WORDS, 0), "c")
            .unwrap();
        if s == "/srv/data" {
            found_cleaned = true;
        }
    }
    assert!(found_cleaned, "expected cleaned prefix /srv/data in CONSTS");
}

/// Linux and macOS keep a network folder of a Windows computer beside the text that version 0.8.1 compared.
#[test]
fn folders_keep_their_network_names() {
    let texts = |conditions: &str, windows: bool| -> BTreeSet<String> {
        let policy = parse_policy_str(
            &format!("policy_id: p\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    {conditions}\n"),
            "folders.yaml",
        )
        .unwrap();
        let settings = Settings {
            windows_paths: windows,
            ..Settings::default()
        };
        let bytes = compile(&[policy], &[], &settings, false).unwrap();
        let view = ParsedFile::open(&bytes).unwrap();
        (0..view.sections[TG_S_CONSTS].count)
            .map(|i| {
                view.check_text(view.text_ref(TG_S_CONSTS, i, CONST_WORDS, 0), "c")
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    let list = r"['\\srv\a', '//srv/b', '\\?\C:\c', 'C:\d', '/e//x/..', '**/f']";
    for conditions in [
        format!("path_classify: {{field: parameters.path, require: {{denied_canonical_prefixes: {list}}}}}"),
        format!("path_classify: {{field: parameters.path, require: {{allowed_canonical_prefixes: {list}}}}}"),
        format!("shell_classify: {{field: parameters.command, require: {{denied_argv_paths: {list}}}}}"),
    ] {
        let (windows, other) = (texts(&conditions, true), texts(&conditions, false));
        for name in [r"\\srv\a", r"\\?\C:\c", "C:/d", "/e", "**/f"] {
            assert!(windows.contains(name) && other.contains(name), "{name}: {windows:?} {other:?}");
        }
        assert!(windows.contains("//srv/b") && !windows.contains("/srv/b") && !windows.contains("/srv/a"));
        assert!(!other.contains("//srv/b") && other.contains("/srv/b") && other.contains("/srv/a"));
    }
    // An allowed "**/x" of write_classify opens folders below the working directory only.
    let write = "write_classify: {path_field: parameters.path, require: {allowed_path_prefixes: ['**/x', '*', '/y'], denied_path_prefixes: ['**/z']}}";
    for windows in [true, false] {
        let texts = texts(write, windows);
        for name in ["./**/x", "./*", "/y", "**/z"] {
            assert!(texts.contains(name), "{name}: {texts:?}");
        }
        assert!(!texts.contains("**/x") && !texts.contains("*"));
    }
}

#[test]
fn settings_watch_agent_ids_and_plugin_env_and_missing_program() {
    let root = repo_root();
    let p_im = load_file(&root.join("examples/content-gen/policies/image_gen_guard.yaml")).unwrap();
    let p_ref = load_file(&root.join("policies/refund_cap.yaml")).unwrap();

    // Missing plugin program -> error names policy, rule, plugin, and plugins: in install.yaml.
    let err = compile(
        std::slice::from_ref(&p_im),
        &[],
        &Settings::default(),
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains(&p_im.policy_id), "missing policy id: {err}");
    assert!(err.contains("llm-classify"), "missing plugin name: {err}");
    assert!(
        err.contains("plugins:") && err.contains("install.yaml"),
        "missing hint: {err}"
    );

    // Plugin env sorting/dedup without case + >32 refused.
    let mut s = Settings {
        agent_id: "default-id".into(),
        ..Settings::default()
    };
    s.agent_ids
        .insert("claude".into(), "tool-guard-claude".into());
    s.agent_ids
        .insert("codex".into(), "tool-guard-codex".into());
    s.plugins.push(PluginConfig {
        name: "llm-classify".into(),
        path: "/opt/tool-guard/llm-classify".into(),
        sha256: "0".repeat(64),
        env: vec![
            "z_var".into(),
            "path".into(),
            "ALPHA_KEY".into(),
            "alpha_key".into(),
            "systemroot".into(),
        ],
        time_ms: 8000,
        max_output: 65536,
    });
    let bytes = compile(
        std::slice::from_ref(&p_im),
        std::slice::from_ref(&p_ref),
        &s,
        false,
    )
    .unwrap();
    let view = ParsedFile::open(&bytes).unwrap();
    let env_r = view.range_ref(TG_S_PLUGINS, 0, PLUGIN_WORDS, 10);
    let env_names: Vec<&str> = (env_r.first..env_r.first + env_r.count)
        .map(|i| {
            view.check_text(view.text_ref(TG_S_CONSTS, i, CONST_WORDS, 0), "e")
                .unwrap()
        })
        .collect();
    assert_eq!(
        env_names,
        vec!["ALPHA_KEY", "HOME", "PATH", "SystemRoot", "TMPDIR", "z_var"]
    );
    // Check per-agent agent_ids override vs fallback.
    let claude_aid = view
        .check_text(view.text_ref(TG_S_AGENTS, 1, AGENT_WORDS, 2), "aid")
        .unwrap();
    let codex_aid = view
        .check_text(view.text_ref(TG_S_AGENTS, 2, AGENT_WORDS, 2), "aid")
        .unwrap();
    let agy_aid = view
        .check_text(view.text_ref(TG_S_AGENTS, 3, AGENT_WORDS, 2), "aid")
        .unwrap();
    assert_eq!(claude_aid, "tool-guard-claude");
    assert_eq!(codex_aid, "tool-guard-codex");
    assert_eq!(agy_aid, "default-id");

    // >32 env vars refused.
    s.plugins[0].env = (0..30).map(|i| format!("V_{i}")).collect();
    assert!(compile(std::slice::from_ref(&p_im), &[], &s, false).is_err());

    // watch mode forces TG_SET_WATCH, clears TG_SET_LOG_REQUIRED, shadow policies, no TG_POL_SYSTEM,
    // caller_mode shadow, on_unreadable allow, claude allow = pass (silent).
    let sw = Settings {
        watch: true,
        log_required: true,
        on_allow: OnAllow::Approve,
        on_unreadable: Effect::Deny,
        caller_mode: PolicyMode::Enforcement,
        ..Settings::default()
    };
    let wb = compile(
        std::slice::from_ref(&p_ref),
        std::slice::from_ref(&p_ref),
        &sw,
        false,
    )
    .unwrap();
    let wv = ParsedFile::open(&wb).unwrap();
    let sflags = wv.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 6);
    assert_eq!(sflags & TG_SET_WATCH, TG_SET_WATCH);
    assert_eq!(sflags & TG_SET_LOG_REQUIRED, 0);
    assert_eq!(wv.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 7), TG_SHADOW);
    assert_eq!(wv.word(TG_S_SETTINGS, 0, SETTINGS_WORDS, 8), TG_ALLOW);
    for i in 0..wv.sections[TG_S_POLICIES].count {
        assert_eq!(wv.word(TG_S_POLICIES, i, POLICY_WORDS, 5), TG_SHADOW);
        assert_eq!(wv.word(TG_S_POLICIES, i, POLICY_WORDS, 6), 0);
    }
    let claude_allow_flags = wv.word(TG_S_AGENTS, 1, AGENT_WORDS, 16 + 4);
    assert_eq!(claude_allow_flags, TG_AN_SILENT);
}

#[test]
fn call_fields_and_shell_json_v2_and_v1_isolation() {
    // Version 1 policy: call.cwd must stay unbound (not TG_F_CWD).
    let p_v1 = parse_policy_str(
        "schema_version: 1\npolicy_id: p1\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules:\n- rule_id: r1\n  name: r\n  rule_type: t\n  effect: deny\n  conditions:\n    field: call.cwd\n    operator: eq\n    value: /tmp\n",
        "v1.yaml",
    )
    .unwrap();
    let b_v1 = compile(&[p_v1], &[], &Settings::default(), false).unwrap();
    let v_v1 = ParsedFile::open(&b_v1).unwrap();
    // Leaf 0 field must be > TG_F_COUNT (unbound custom field), not TG_F_CWD (6).
    assert!(v_v1.word(TG_S_LEAVES, 0, LEAF_WORDS, 1) >= TG_F_COUNT);

    // Version 2 policy (constructed via domain::Policy): all call.* fields and inside/outside work.
    let mut p_v2 = parse_policy_str(
        "schema_version: 1\npolicy_id: p2\norg_id: o\nname: n\nversion: 1\nscope:\n  intentionally_global: true\nrules: []\n",
        "v2.yaml",
    )
    .unwrap();
    p_v2.schema_version = 2;
    p_v2.rules.push(Rule {
        rule_id: "r_writes".into(),
        name: "writes".into(),
        description: String::new(),
        rule_type: "path".into(),
        enabled: None,
        conditions: Condition {
            field: "call.writes".into(),
            operator: "inside".into(),
            value: Some(Value::Array(vec![Value::String("~/secret".into())])),
            ..Condition::default()
        },
        effect: "deny".into(),
        effect_config: EffectConfig::default(),
        citation: Citation::default(),
        priority: 0,
    });
    p_v2.rules.push(Rule {
        rule_id: "r_cwd".into(),
        name: "cwd".into(),
        description: String::new(),
        rule_type: "path".into(),
        enabled: None,
        conditions: Condition {
            field: "call.cwd".into(),
            operator: "outside".into(),
            value: Some(Value::Array(vec![Value::String("/work".into())])),
            ..Condition::default()
        },
        effect: "flag".into(),
        effect_config: EffectConfig::default(),
        citation: Citation::default(),
        priority: 0,
    });

    let s = Settings {
        home: "/users/tester".into(),
        shell_home: "/users/tester".into(),
        ..Settings::default()
    };
    let b_v2 = compile(&[p_v2.clone()], &[], &s, false).unwrap();
    let v_v2 = ParsedFile::open(&b_v2).unwrap();

    // Verify TG_X_WRITES and TG_X_MARKED fields exist with 9 lines of shell data (the last one is /users/tester) and 4 patch marks.
    let mut saw_writes = false;
    let mut saw_marked = false;
    for i in 0..v_v2.sections[TG_S_FIELDS].count {
        let tr = v_v2.word(TG_S_FIELDS, i, FIELD_WORDS, 2);
        let arg = v_v2.word(TG_S_FIELDS, i, FIELD_WORDS, 3);
        if tr == TG_X_WRITES {
            let txt = v_v2
                .check_text(v_v2.text_ref(TG_S_CONSTS, arg, CONST_WORDS, 0), "sh")
                .unwrap();
            let lines: Vec<&str> = txt.split('\n').collect();
            assert_eq!(lines.len(), 9);
            assert_eq!(lines[8], "/users/tester");
            saw_writes = true;
        } else if tr == TG_X_MARKED {
            let txt = v_v2
                .check_text(v_v2.text_ref(TG_S_CONSTS, arg, CONST_WORDS, 0), "mk")
                .unwrap();
            let lines: Vec<&str> = txt.split('\n').collect();
            assert_eq!(lines.len(), 4);
            assert_eq!(lines[0], "*** Add File: ");
            saw_marked = true;
        }
    }
    assert!(saw_writes && saw_marked);

    // `inside` under `not` is refused with hint to use `outside`.
    let mut p_bad = p_v2;
    p_bad.rules[0].conditions = Condition {
        not: Some(Box::new(p_bad.rules[0].conditions.clone())),
        ..Condition::default()
    };
    let err = compile(&[p_bad], &[], &s, false).unwrap_err().to_string();
    assert!(err.contains("outside"), "expected hint: {err}");
}

#[test]
fn llm_classify_is_found_next_to_the_program() {
    let dir = std::env::temp_dir().join(format!("tg-bundled-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("llm-classify{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&file, "program").unwrap();
    let text = |name: &str| {
        format!(
            "schema_version: 2\npolicy_id: p\norg_id: o\nname: p\nversion: 1\nscope: {{intentionally_global: true}}\nrules:\n\
             - {{rule_id: r, name: r, rule_type: t, effect: deny, conditions: {{plugin: {{name: {name}, fields: [parameters.a]}}}}}}\n"
        )
    };
    let build = |name: &str, settings: &Settings| {
        let policy = tg_policy::parse_policy_str(&text(name), "p.yaml").unwrap();
        compile(&[policy], &[], settings, true)
    };
    let here = Settings {
        program_dir: dir.clone(),
        ..Settings::default()
    };
    let bytes = build("llm-classify", &here).unwrap();
    let text_of_path = file.to_str().unwrap().as_bytes();
    assert!(bytes.windows(text_of_path.len()).any(|w| w == text_of_path));
    let e = build("llm-classify", &Settings::default()).unwrap_err();
    assert!(e.only_new, "{e}");
    // A policy cannot start another program that lies there.
    std::fs::write(dir.join("other"), "program").unwrap();
    assert!(build("other", &here).unwrap_err().only_new);
    let option =
        tg_policy::PluginConfig::from_option(&format!("other={}", dir.join("other").display()))
            .unwrap();
    build(
        "other",
        &Settings {
            plugins: vec![option],
            ..Settings::default()
        },
    )
    .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn go_126_re2_compatibility() {
    use tg_policy::pattern::{
        compile_pattern, eval_prog, eval_table, validate_go_regex, CompiledPattern,
    };
    let matches = |pat: &str, text: &str| -> bool {
        match compile_pattern(pat, false).unwrap() {
            CompiledPattern::Table(t) => eval_table(&t, text.as_bytes()),
            CompiledPattern::Prog(p) => eval_prog(&p, text.as_bytes()),
        }
    };
    // Leading-zero multi-digit repeats are literals in Go RE2.
    assert!(matches("^a{01}$", "a{01}") && !matches("^a{01}$", "a"));
    assert!(matches("^a{1,02}$", "a{1,02}") && !matches("^a{1,02}$", "aa"));
    // Escaped ASCII non-alphanumeric (including space) is allowed; non-ASCII escape refused.
    assert!(matches(r"^a\ b$", "a b"));
    assert!(matches(r"^\-\_\~\@\#\/$", "-_~@#/"));
    assert!(validate_go_regex(r"^\é$").is_err());
    // Repeated and reset inline flags, plus repeat after inline flag.
    assert!(matches("(?ii)A", "a"));
    assert!(matches("(?i-i)A", "A") && !matches("(?i-i)A", "a"));
    assert!(matches("0{2}(?-ii)?", ""));
    assert!(matches("a(?i)+", "aaa"));
    // Go 1.26 Unicode property canonical names, aliases, Any/Assigned/ASCII.
    assert!(matches(r"\p{Letter}", "a") && matches(r"\p{letter}", "a"));
    assert!(matches(r"\p{greek}", "α") && matches(r"\pl", "a"));
    assert!(matches(r"\p{Any}", "a") && !matches(r"[\P{Any}]", "a") && matches(r"[^\P{Any}]", "a"));
    assert!(validate_go_regex(r"\p{Old_Italic}").is_err());
    assert!(validate_go_regex(r"\p{Script=Greek}").is_err());
    assert!(validate_go_regex(r"\p{IsGreek}").is_err());
    // Backreferences \1..\7 without following octal digit refused; \0 and 2-digit octal accepted.
    for d in '1'..='7' {
        assert!(validate_go_regex(&format!("\\{d}")).is_err());
        assert!(validate_go_regex(&format!("(a)\\{d}")).is_err());
    }
    assert!(matches(r"\12", "\n") && matches(r"\0", "\0"));
    // Stacked quantifiers and nested repeat counts > 1000 refused.
    for bad in [
        "a++",
        "a**",
        "a??+",
        "a*??",
        "a{1}{2}",
        "(a{50}){21}",
        "((a{10}){10}){11}",
    ] {
        assert!(validate_go_regex(bad).is_err(), "should reject {bad:?}");
    }
    assert!(validate_go_regex("(a{50}){20}").is_ok());
    assert!(validate_go_regex("(a{50}){0}").is_ok());
}

#[test]
fn yaml_timestamps_floats_hex_and_version_32bit() {
    use tg_policy::hash::policy_set_hash;
    use tg_policy::yaml_load::parse_go_float;

    let pol = |extra: &str, cond: &str| {
        format!(
            "schema_version: 1\npolicy_id: fruit\nversion: 1\nscope: {{intentionally_global: true}}\n{extra}rules:\n  - rule_id: color\n    effect: flag\n    citation: {{excerpt: review}}\n    conditions: {{{cond}}}\n"
        )
    };
    let eq_a = "field: parameters.x, operator: eq, value: a";

    // Timestamps: quoted +00:00, .000Z, plain Z normalize identically to 0.8.1.
    let p_z =
        parse_policy_str(&pol("created_at: '2026-12-01T00:00:00Z'\n", eq_a), "z.yaml").unwrap();
    let p_plus0 = parse_policy_str(
        &pol("created_at: '2026-12-01T00:00:00+00:00'\n", eq_a),
        "p0.yaml",
    )
    .unwrap();
    let p_ms0 = parse_policy_str(
        &pol("created_at: '2026-12-01T00:00:00.000Z'\n", eq_a),
        "ms0.yaml",
    )
    .unwrap();
    let p_plain =
        parse_policy_str(&pol("created_at: 2026-12-01T00:0:0Z\n", eq_a), "pl.yaml").unwrap();
    let p_h1 =
        parse_policy_str(&pol("created_at: '2026-12-01T0:00:00Z'\n", eq_a), "h1.yaml").unwrap();
    assert_eq!(p_plus0.created_at, "2026-12-01T00:00:00Z");
    assert_eq!(p_ms0.created_at, "2026-12-01T00:00:00Z");
    assert_eq!(p_h1.created_at, "2026-12-01T00:00:00Z");
    let h_z = policy_set_hash(&[p_z]);
    assert_eq!(h_z, policy_set_hash(&[p_plus0]));
    assert_eq!(h_z, policy_set_hash(&[p_ms0]));
    assert_eq!(h_z, policy_set_hash(&[p_plain]));
    assert_eq!(h_z, policy_set_hash(&[p_h1]));
    let p_nano = parse_policy_str(
        &pol("created_at: '2026-12-01T00:00:00.123456789012Z'\n", eq_a),
        "nano.yaml",
    )
    .unwrap();
    assert_eq!(p_nano.created_at, "2026-12-01T00:00:00.123456789Z");
    // Invalid dates and non-timestamps are refused.
    assert!(parse_policy_str(
        &pol("created_at: '2026-02-31T00:00:00Z'\n", eq_a),
        "bad1.yaml"
    )
    .is_err());
    assert!(parse_policy_str(
        &pol("created_at: 'this is not a timestamp'\n", eq_a),
        "bad2.yaml"
    )
    .is_err());

    // Floats in policy hash use Go's round-half-to-even formatting.
    let p_f0 = parse_policy_str(
        &pol(
            "",
            "field: parameters.x, operator: eq, value: 1234567890123456.25",
        ),
        "f0.yaml",
    )
    .unwrap();
    assert_eq!(
        policy_set_hash(&[p_f0]),
        "sha256:f564c26247e765882d732c3d4751224cc1889dd293a9d690f037bfdb6adf31e3"
    );

    // Exact IEEE-754 hex float rounding (subnormals and ties-to-even).
    assert_eq!(parse_go_float("0x1p-1074"), Some(5e-324));
    assert_eq!(
        parse_go_float("0x1.000000000000081p0"),
        Some(1.0 + f64::EPSILON)
    );
    assert_eq!(parse_go_float("0x1.00000000000008p0"), Some(1.0));
    assert_eq!(parse_go_float("0x0.8p1024"), Some(2.0_f64.powi(1023)));
    assert_eq!(parse_go_float("0x1.001p-1074"), Some(5e-324));

    // Policy version must fit in u32.
    let v_ok = pol("", eq_a).replace("\nversion: 1", "\nversion: 4294967295");
    assert_eq!(
        parse_policy_str(&v_ok, "vok.yaml").unwrap().version,
        4294967295
    );
    for bad_v in ["-1", "4294967296", "9223372036854775807"] {
        let s = pol("", eq_a).replace("\nversion: 1", &format!("\nversion: {bad_v}"));
        assert!(
            parse_policy_str(&s, "vbad.yaml").is_err(),
            "should reject version {bad_v}"
        );
    }
}

#[test]
fn v2_rejections_and_v1_lint_warnings() {
    use tg_policy::lint::lint_policy;

    let mk = |sv: i64, extra: &str, cond: &str| {
        format!(
            "schema_version: {sv}\npolicy_id: fruit\nversion: 1\nscope: {{tool_groups: [fruit]}}\n{extra}rules:\n  - rule_id: color\n    effect: flag\n    citation: {{excerpt: review}}\n    conditions: {{{cond}}}\n"
        )
    };
    let check_v2_err = |extra: &str, cond: &str, needle: &str| {
        let p = parse_policy_str(&mk(2, extra, cond), "v2.yaml").unwrap();
        let err = validate_policy(&p).unwrap_err().to_string();
        assert!(err.contains(needle), "expected {needle:?} in {err:?}");
    };
    let check_v1_warn = |cond: &str, rule: &str| {
        let p = parse_policy_str(&mk(1, "", cond), "v1.yaml").unwrap();
        validate_policy(&p).unwrap();
        let findings = lint_policy(&p);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == rule && f.severity == "warn"),
            "expected warn {rule:?} in {findings:?}"
        );
    };

    // 1. ${name} inside [...] or \Q...\E: refused in v2, warned in v1.
    check_v2_err(
        "lists: {pair: [a, b]}\n",
        "field: parameters.x, operator: regex, value: '^[${pair}]$'",
        "character class",
    );
    check_v2_err(
        "lists: {pair: [a, b]}\n",
        "field: parameters.x, operator: regex, value: '^\\Q${pair}\\E$'",
        "\\Q and \\E",
    );
    // Escaped $\{ in v2 still works.
    let lit = parse_policy_str(
        &mk(
            2,
            "lists: {fruit: [a]}\n",
            "field: parameters.x, operator: regex, value: '^$\\{fruit}$'",
        ),
        "lit.yaml",
    )
    .unwrap();
    validate_policy(&lit).unwrap();
    check_v1_warn(
        "field: parameters.x, operator: regex, value: '^[${pair}]$'",
        "ref-in-class-or-quote",
    );
    check_v1_warn(
        "field: parameters.x, operator: regex, value: '^\\Q${pair}\\E$'",
        "ref-in-class-or-quote",
    );

    // 2. Mixed and/or/not with stray field/operator/value: refused in v2, warned in v1.
    check_v2_err(
        "",
        "and: [{field: parameters.x, operator: exists}], operator: eq, value: a",
        "mix and/or/not",
    );
    check_v2_err(
        "",
        "or: [{field: parameters.x, operator: eq, value: a}], field: parameters.y",
        "mix and/or/not",
    );
    check_v1_warn(
        "and: [{field: parameters.x, operator: exists}], operator: eq, value: a",
        "mixed-condition-keys",
    );
    check_v1_warn(
        "or: [{field: parameters.x, operator: eq, value: a}], field: parameters.y",
        "mixed-condition-keys",
    );

    // 3. Unknown field prefix (parametres.x): refused in v2, warned in v1.
    check_v2_err(
        "",
        "field: parametres.x, operator: eq, value: a",
        "unknown field",
    );
    check_v1_warn(
        "field: parametres.x, operator: eq, value: a",
        "unknown-field-prefix",
    );

    // 4. Empty list for in / not_in: warned by lint.
    check_v1_warn(
        "field: parameters.x, operator: in, value: []",
        "empty-in-list",
    );
}

#[test]
fn unified_lint_duplicate_key_lines_and_large_pattern_error() {
    use tg_policy::lint::lint_policy;
    use tg_policy::pattern::compile_prog;

    // 1. Library tg_policy::lint matches CLI lint_policy on both v1 and v2.
    let p = parse_policy_str(
        "schema_version: 1\npolicy_id: p\nversion: 1\nscope: {tool_names: [bash]}\nrules:\n  - rule_id: r\n    effect: deny\n    conditions: {field: parametres.x, operator: in, value: []}\n",
        "p.yaml",
    )
    .unwrap();
    let lib_rules: Vec<String> = tg_policy::lint(std::slice::from_ref(&p))
        .into_iter()
        .map(|f| f.rule_id)
        .collect();
    let cli_rules: Vec<String> = lint_policy(&p).into_iter().map(|f| f.rule).collect();
    assert_eq!(lib_rules, cli_rules);
    assert!(lib_rules.contains(&"unknown-field-prefix".to_string()));
    assert!(lib_rules.contains(&"empty-in-list".to_string()));

    // 2. Duplicate YAML key names both lines.
    let dup = "schema_version: 1\npolicy_id: a\nversion: 1\nscope: {intentionally_global: true}\nrules: []\npolicy_id: b\n";
    let err = parse_policy_str(dup, "dup.yaml").unwrap_err().to_string();
    assert!(
        err.contains("line 6") && err.contains("line 2"),
        "expected both line numbers in {err:?}"
    );

    // 3. Large-pattern error reports byte size and first 80 chars, not the full pattern.
    let big = "a".repeat(262144);
    let err = compile_prog(&big).unwrap_err().to_string();
    assert!(
        err.contains("262144 bytes"),
        "expected byte size in {err:?}"
    );
    assert!(
        err.len() < 240,
        "error message too long ({} bytes): {err}",
        err.len()
    );
}

#[test]
fn character_programs_match_081() {
    for (pat, yes, no) in [
        (r"curl.{0,200}token", "curlä中🙂token", "curl\ntoken"),
        (r"(?i)drop.{0,1000}table", "DROP中Table", "drop\ntable"),
        (r"^\p{L}{1,300}$", "a你好ä", "a🙂"),
        (r"^\p{L}{1,1000}$", "ä漢", "123"),
        (r"^\p{L}$", "ä", "\u{143be}"),
        (r"^\p{Cn}$", "\u{143be}", "ä"),
        (r"^\p{Mn}$", "\u{1171e}", "A"),
        (r"^\p{Mc}$", "\u{903}", "\u{1171e}"),
        (r"(?i)^\p{Lu}$", "a", "\u{19b}"),
        (r"(?i)^\x{a7cb}$", "\u{a7cb}", "\u{264}"),
        (r"(?i)^[ΐ]$", "ΐ", "\u{1fd3}"),
        (r"[^\x00-\x7F]{1,1000}x", "🙂x", "ax"),
        (r"(?m)^a(?:|中)+$", "x\na中\nb", "aa"),
        (r"(?s)\bA.\B🙂", "A\n🙂", "AA🙂"),
        (r"(?i)\b(abc|ä|K)\b", "ä k!", "ä"),
        (r"^(?:|a?)*$", "aa", "b"),
        (r"^(?:中😄|中😊|中🙂)$", "中🙂", "中😊🙂"),
    ] {
        let prog = compile_prog(pat).unwrap();
        assert_eq!(
            prog.anchored,
            u32::from(pat.trim_start_matches("(?i)").starts_with('^'))
        );
        assert!(eval_prog(&prog, yes.as_bytes()), "{pat}");
        assert!(!eval_prog(&prog, no.as_bytes()), "{pat}");
        if let CompiledPattern::Table(t) = compile_pattern(pat, false).unwrap() {
            assert!(eval_table(&t, yes.as_bytes()), "{pat}");
            assert!(!eval_table(&t, no.as_bytes()), "{pat}");
        }
    }
    let p = compile_prog(r"^(a|bc|\d{2}){500}z").unwrap();
    assert!(eval_prog(&p, format!("{}z", "bc".repeat(500)).as_bytes()));
    assert!(!eval_prog(&p, format!("{}z", "bc".repeat(499)).as_bytes()));
    assert!(eval_prog(&compile_prog("^��$").unwrap(), &[0xe2, 0x80]));
    let p = compile_prog(r"^\p{L}{1,1000}$").unwrap();
    assert_eq!(p.sets.len(), 1);
    assert_eq!(p.insts.len(), 2002);
}

#[test]
fn repeated_classes_share_file_storage_and_heavy_patterns_get_no_table() {
    let mut yaml = String::from("policy_id: p\nrules:\n");
    let heavy = ["a.{0,100}b", "curl.{0,200}token"].map(String::from);
    for (i, pat) in heavy
        .into_iter()
        .chain((0..200).map(|i| format!("a{i}[ä汉]")))
        .enumerate()
    {
        yaml.push_str(&format!("- {{rule_id: r{i}, effect: deny, conditions: {{field: parameters.x, operator: regex, value: '{pat}'}}}}\n"));
    }
    let policy = parse_policy_str(&yaml, "p.yaml").unwrap();
    let build = |quick| {
        compile(
            std::slice::from_ref(&policy),
            &[],
            &Settings::default(),
            quick,
        )
        .unwrap()
    };
    let normal = build(false);
    let view = ParsedFile::open(&normal).unwrap();
    assert_eq!(view.sections[TG_S_TABLES].count, 200);
    assert_eq!(view.sections[TG_S_PROGS].count, 2);
    assert_eq!(normal, build(false));
    let bytes = build(true);
    let view = ParsedFile::open(&bytes).unwrap();
    let mut offsets = BTreeSet::new();
    for i in 0..view.sections[TG_S_INSTS].count {
        if view.word(TG_S_INSTS, i, INST_WORDS, 0) == TG_I_SET {
            offsets.insert(view.word(TG_S_INSTS, i, INST_WORDS, 1));
        }
    }
    assert_eq!(offsets.len(), 2); // `.` and [ä汉]
    let keywords = (0..5000)
        .map(|i| format!("中word{i:05}"))
        .collect::<Vec<_>>()
        .join("|");
    let prog = compile_prog(&keywords).unwrap();
    assert!(prog.insts.len() < 5000);
    assert!(eval_prog(&prog, "中word04999".as_bytes()));
    assert!(!eval_prog(&prog, "中word05000".as_bytes()));
}

#[test]
fn new_refusals_keep_their_mark_through_policy_context() {
    let check = |cond: &str| {
        let text = format!(
            "policy_id: p\nrules:\n- {{rule_id: r, effect: deny, conditions: {{{cond}}}}}\n"
        );
        let policy = parse_policy_str(&text, "p.yaml")?;
        validate_policy(&policy)?;
        compile(&[policy], &[], &Settings::default(), true)
    };
    for cond in [
        "field: call.foo, operator: exists",
        "field: x, operator: gt_field, value: call.cwd",
        "field: reversibility_risk, operator: exists",
        "sql_classify: {dialect: postgres}",
        "shell_classify: {require: {argv_env_pattern_deny: '['}}",
    ] {
        assert!(check(cond).unwrap_err().only_new, "{cond}");
    }
    for cond in [
        "field: x, operator: regex, value: '['",
        "field: x, operator: regex, value: 'x{1001}'",
        "field: x, operator: exists, value: 2",
        "field: x, operator: unknown",
    ] {
        assert!(!check(cond).unwrap_err().only_new, "{cond}");
    }
    for header in ["version: -1", "version: 4294967296", "name: !!binary /w=="] {
        let text = format!("policy_id: p\n{header}\nrules: []\n");
        assert!(parse_policy_str(&text, "p.yaml").unwrap_err().only_new);
    }
    assert!(
        compile_prog(&"a".repeat(TG_MAX_PROG as usize))
            .unwrap_err()
            .only_new
    );
}

#[test]
fn large_policy_sections_are_readable() {
    let mut policies = Vec::new();
    for i in 0..300 {
        let mut p = Policy {
            schema_version: 1,
            policy_id: format!("p{i}"),
            status: PolicyStatus::Approved,
            ..Policy::default()
        };
        for j in 0..15 {
            p.rules.push(Rule {
                rule_id: format!("r{j}"),
                effect: "deny".into(),
                conditions: Condition {
                    field: format!("parameters.x{i}"),
                    operator: "regex".into(),
                    value: Some(Value::String(format!(
                        r"(?i)\bWORD{}.{{0,60}}(prod|live)\b",
                        (i * 15 + j) % 200
                    ))),
                    ..Condition::default()
                },
                ..Rule::default()
            });
        }
        policies.push(p);
    }
    let bytes = compile(&policies, &[], &Settings::default(), true).unwrap();
    let view = ParsedFile::open(&bytes).unwrap();
    assert_eq!(view.sections[TG_S_POLICIES].count, 300);
    assert_eq!(view.sections[TG_S_RULES].count, 4500);
    assert_eq!(view.sections[TG_S_SCANS].count, 4500);
    assert!(view.sections[TG_S_FIELDS].count >= 300);
    assert_eq!(view.sections[TG_S_PROGS].count, 200);
}
