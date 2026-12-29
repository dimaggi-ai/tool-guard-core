use tg_policy::format::{ParsedFile, TG_S_PLUGINS};
use tg_policy::{
    compile, parse_policy_str, policy_set_hash, validate_policy, PluginConfig, Settings,
};

#[test]
fn hash_uses_unexpanded_definitions_tests_and_plugin_settings() {
    let src = r#"schema_version: 2
policy_id: test
lists: {ids: [item]}
patterns: {match_id: '${ids}'}
rules:
  - rule_id: block
    effect: deny
    conditions: {field: parameters.x, operator: regex, value: '${match_id}'}
  - rule_id: check
    effect: flag
    conditions: {plugin: {name: check, fields: [parameters.x], settings: {threshold: 7}}}
tests: [{call: {turn_number: 9007199254740993}, expect: flag}]
"#;
    let p = parse_policy_str(src, "policy").unwrap();
    let hash = |s: &str| policy_set_hash(&[parse_policy_str(s, "another/path").unwrap()]);
    assert_eq!(p.tests[0].call["turn_number"], 9007199254740993_i64);
    let initial = policy_set_hash(std::slice::from_ref(&p));
    validate_policy(&p).unwrap();
    assert_eq!(hash(src), initial);
    for (from, to) in [
        ("item", "other"),
        ("${ids}", "(?:item)"),
        ("flag}]", "allow}]"),
        ("threshold: 7", "threshold: 8"),
        ("match_id", "new_name"),
    ] {
        assert_ne!(hash(&src.replace(from, to)), initial, "{from}");
    }
    let empty = "schema_version: 2\npolicy_id: empty\n";
    assert_eq!(
        hash(empty),
        hash(&format!("{empty}lists: {{}}\npatterns: {{}}\ntests: []\n"))
    );
}

#[test]
fn legacy_and_named_plugins_share_a_record() {
    let src = r#"schema_version: 2
policy_id: shared
rules:
  - rule_id: first
    effect: deny
    conditions:
      llm_classify: {prompt_field: parameters.text, model: example, forbidden: [bad]}
  - rule_id: second
    effect: flag
    conditions:
      plugin:
        name: llm-classify
        fields: [parameters.text]
        settings: {model: example, forbidden: [bad], backend: ollama, prompt_field: parameters.text}
"#;
    let policy = parse_policy_str(src, "shared.yaml").unwrap();
    validate_policy(&policy).unwrap();
    let settings = Settings {
        plugins: vec![PluginConfig {
            name: "llm-classify".into(),
            path: "/opt/check".into(),
            sha256: "0".repeat(64),
            env: vec!["PATH".into(), "EXTRA".into()],
            time_ms: 500,
            max_output: 512,
        }],
        ..Settings::default()
    };
    for quick in [false, true] {
        let file = compile(std::slice::from_ref(&policy), &[], &settings, quick).unwrap();
        assert_eq!(
            ParsedFile::open(&file).unwrap().sections[TG_S_PLUGINS].count,
            1
        );
    }
}

#[test]
fn only_named_call_fields_are_accepted() {
    for field in [
        "call.writes",
        "call.shell_writes",
        "call.file_targets",
        "call.patch_files",
        "call.cwd",
    ] {
        let source=format!("policy_id: p\nrules: [{{rule_id: check, effect: deny, conditions: {{field: {field}, operator: exists}}}}]\n");
        assert!(validate_policy(&parse_policy_str(&source, "v1").unwrap()).is_err());
        validate_policy(&parse_policy_str(&format!("schema_version: 2\n{source}"), "v2").unwrap())
            .unwrap();
    }
}
