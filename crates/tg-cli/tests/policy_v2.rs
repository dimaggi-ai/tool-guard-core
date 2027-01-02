use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tg-v2-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn put(&self, name: &str, source: &str) {
        fs::write(self.0.join(name), source).unwrap()
    }
    fn run(&self, args: &[&str], expected: i32) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_tg"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        let result = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.code(), Some(expected), "{args:?}: {result}");
        result
    }
    fn reject(&self, source: &str, why: &str) {
        self.put("bad.yaml", source);
        let msg = self.run(&["compile", "-o", "bad.tgp", "bad.yaml"], 1);
        assert!(!self.0.join("bad.tgp").exists());
        assert!(
            msg.contains("bad.yaml") && msg.contains(why),
            "{why} missing from {msg}"
        );
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

const SAMPLE: &str = r#"schema_version: 2
policy_id: example
mode: shadow
scope: {tool_groups: [shell]}
lists:
  items: ['a.b','x+','[x]','a|b','a(b)','a?','a*','a^','a$','a\b','{3}']
patterns:
  token: '${items}|other'
  whole: '^${token}$'
rules:
  - rule_id: expression
    conditions: {field: parameters.command, operator: regex, value: '${whole}'}
    effect: deny
  - rule_id: literal
    conditions: {field: parameters.command, operator: regex, value: '^$\{item\}$'}
    effect: escalate
  - rule_id: membership
    conditions: {field: parameters.command, operator: in, value: '${items}'}
    effect: flag
  - rule_id: except
    conditions: {field: parameters.command, operator: not_in, value: '${items}'}
    effect: flag
tests:
  - {call: 'x+', expect: deny, rule: membership}
  - {call: 'a.b', expect: deny, rule: expression}
  - {call: 'axb', expect: flag, rule: except}
  - {call: '${item}', expect: ask, rule: literal}
  - {call: 'other', expect: deny}
  - {call: {tool_group: different}, expect: allow}
  - {agent: claude, call: {tool_name: Bash, tool_input: {command: '[x]'}}, expect: deny}
  - {agent: codex, call: {tool_name: bash, tool_input: {command: 'a|b'}}, expect: deny}
  - {agent: antigravity, call: {toolCall: {name: run_command, args: {CommandLine: 'a(b)'}}}, expect: deny}
"#;

#[test]
fn test_command() {
    let f = Files::new();
    f.put("first", SAMPLE);
    f.put(
        "second",
        "schema_version: 2\npolicy_id: example\ntests: [{call: 'x+', expect: allow}]\n",
    );
    assert_eq!(
        f.run(&["test", "first", "second"], 0)
            .matches(": ok ")
            .count(),
        10
    );
    f.run(&["test"], 2);
    f.run(&["test", "unknown"], 1);
    for (from, to) in [
        (
            "expect: deny, rule: membership",
            "expect: allow, rule: membership",
        ),
        ("rule: membership", "rule: except"),
    ] {
        f.put("bad", &SAMPLE.replace(from, to));
        let msg = f.run(&["test", "bad"], 3);
        for word in ["x+", "expected", "got deny", "expression", "membership"] {
            assert!(msg.contains(word), "{msg}")
        }
    }
}

#[test]
fn strict_sources_and_no_partial_output() {
    let f = Files::new();
    for (key, why) in [
        ("lists: {Bad: [a]}", "rename"),
        ("lists: {1a: [a]}", "rename"),
        ("patterns: {a-b: x}", "rename"),
        ("lists: {x: [a]}\npatterns: {x: b}", "different names"),
        ("lists: {x: [2]}", "lists"),
        ("lists: {x: []}", "nonempty"),
        ("lists: {x: [\"a\\nb\"]}", "line breaks"),
        ("patterns: {x: '${y}', y: '${x}'}", "circular"),
        ("patterns: {x: '${missing}'}", "define"),
        ("patterns: {x: '['}", "fix pattern"),
        ("patterns: {x: 12}", "patterns"),
        ("tests: {}", "tests"),
        ("tests: [{call: {}, expect: error}]", "expect"),
        ("tests: [{call: [], expect: ask}]", "object"),
        ("tests: [{call: {}, agent: other, expect: ask}]", "agent"),
        ("tests: [{call: {}, expect: ask, typo: true}]", "typo"),
        ("tests: [{call: {}, expect: deny, rule: 1}]", "tests"),
        ("tests: [{call: run, agent: codex, expect: deny}]", "object"),
        ("tests: [{call: {}}]", "expect"),
        ("tests: [{expect: allow}]", "call"),
    ] {
        f.reject(
            &format!("schema_version: 2\npolicy_id: check\n{key}\n"),
            why,
        );
    }
    for (cond, why) in [
        (
            "{field: parameters.x, operator: regex, value: '${other}'}",
            "define",
        ),
        (
            "{field: parameters.x, operator: in, value: '${re}'}",
            "lists",
        ),
        (
            "{field: parameters.x, operator: not_in, value: 'prefix${items}'}",
            "single",
        ),
        (
            "{field: parameters.x, operator: inside, value: [relative]}",
            "absolute",
        ),
        (
            "{field: parameters.x, operator: outside, value: []}",
            "at least one",
        ),
        (
            "{not: {field: parameters.x, operator: inside, value: [/tmp]}}",
            "use outside",
        ),
        (
            "{not: {field: parameters.x, operator: outside, value: [/tmp]}}",
            "use inside",
        ),
        ("{field: parametres.x, operator: exists}", "unknown field"),
        ("{field: call.unlisted, operator: exists}", "unknown field"),
        (
            "{field: call.writes, operator: regex, value: '.*'}",
            "inside",
        ),
        (
            "{plugin: {name: checker, fields: [tool_name], settings: []}}",
            "plugin",
        ),
        (
            "{plugin: {name: checker, fields: [tool_name], path: command}}",
            "path",
        ),
        ("{plugin: {name: checker, fields: []}}", "field"),
        (
            "{not: {plugin: {name: checker, fields: [tool_name]}}}",
            "not",
        ),
        (
            "{plugin: {name: checker, fields: [tool_name]}}",
            "install.yaml",
        ),
    ] {
        let src=format!("schema_version: 2\npolicy_id: check\npatterns: {{re: a}}\nrules:\n  - rule_id: check-one\n    effect: deny\n    conditions: {cond}\n");
        f.reject(&src, why);
        f.reject(&src, "check-one");
    }
    for key in [
        "lists: {}",
        "patterns: {}",
        "tests: []",
        "rules: [{effect: deny, conditions: {plugin: {name: x, fields: [tool_name]}}}]",
        "rules: [{effect: deny, conditions: {field: call.cwd, operator: exists}}]",
        "rules: [{effect: deny, conditions: {field: x, operator: outside, value: [/tmp]}}]",
    ] {
        f.reject(
            &format!("schema_version: 1\npolicy_id: check\n{key}"),
            "unknown",
        );
    }
}

#[test]
fn limits() {
    let f = Files::new();
    let mut src = "schema_version: 2\npolicy_id: max\npatterns:\n  p0: a\n".to_owned();
    for i in 1..16 {
        src.push_str(&format!("  p{i}: '${{p{}}}'\n", i - 1));
    }
    f.put("max", &src);
    f.run(&["compile", "-o", "ok", "max"], 0);
    f.reject(&(src + "  p16: '${p15}'\n"), "16");
    let sized = |n| {
        format!(
            "schema_version: 2\npolicy_id: size\nlists: {{word: ['{}']}}\n",
            "a".repeat(n)
        )
    };
    f.put("max", &sized(256 * 1024 - 4));
    f.run(&["compile", "-o", "ok", "max"], 0);
    f.reject(&sized(256 * 1024 - 3), "256 KiB");
    f.reject(
        &(sized(140000) + "patterns: {many: '${word}${word}'}\n"),
        "256 KiB",
    );
}

#[test]
fn text_that_looks_like_a_reference() {
    let f = Files::new();
    for pattern in [
        r"^$\{pair}$",
        r"^\$\{pair}$",
        r"^\Q$\{pair}\E$",
        r"^[$\{]{2}pair}$",
        r"^[\$\{]{2}pair}$",
    ] {
        f.put(
            "text",
            &format!(
                "schema_version: 2
policy_id: x
scope: {{tool_groups: [shell]}}
lists: {{pair: [a]}}
rules:
  - rule_id: text
    conditions: {{field: parameters.command, operator: regex, value: '{pattern}'}}
    effect: deny
tests:
  - {{call: '${{pair}}', expect: deny}}
  - {{call: a, expect: allow}}
"
            ),
        );
        f.run(&["test", "text"], 0);
    }
}

#[test]
fn lint_tracks_references_and_expanded_conditions() {
    let f = Files::new();
    let input = SAMPLE
        .split("tests:")
        .next()
        .unwrap()
        .replace("  token:", "  spare: '${alone}'\n  token:")
        .replace("  items:", "  alone: [unused]\n  items:");
    f.put("lint",&format!("{input}  - rule_id: duplicate\n    conditions: {{field: parameters.command, operator: regex, value: '${{whole}}'}}\n    effect: flag\n"));
    let msg = f.run(&["lint", "-policy", "lint"], 0);
    for rule in [
        "unused-pattern",
        "unused-list",
        "missing-tests",
        "duplicate-condition",
        "rule-missing-citation",
    ] {
        assert!(msg.contains(rule), "{msg}");
    }
    assert_eq!(msg.matches("unused-").count(), 2);
}

#[test]
fn assumes_plugin_rules_match() {
    let f = Files::new();
    f.put(
        "plugin",
        r#"schema_version: 2
policy_id: sample
rules:
  - rule_id: screening
    conditions:
      and:
        - {field: parameters.x, operator: exists}
        - plugin: {name: checker, fields: [parameters.prompt], settings: {max: 12}}
    effect: deny
  - rule_id: old
    conditions: {llm_classify: {prompt_field: parameters.prompt, forbidden: [unsafe]}}
    effect: flag
tests:
  - {call: {}, expect: deny, rule: screening}
  - {call: {}, expect: deny, rule: old}
"#,
    );
    let msg = f.run(&["test", "plugin"], 0);
    assert!(
        msg.contains("Plug-ins were not run") && msg.contains("screening, old"),
        "{msg}"
    );
}

#[test]
#[cfg(unix)]
fn folder_operators() {
    let f = Files::new();
    std::os::unix::fs::symlink(f.0.parent().unwrap(), f.0.join("link")).unwrap();
    let sample = r#"schema_version: 2
policy_id: folders
rules:
  - rule_id: in
    conditions: {field: parameters.x, operator: inside, value: ['DIR/*/data', '/files/**/archive', '~/private']}
    effect: flag
  - rule_id: out
    conditions: {field: parameters.x, operator: outside, value: ['DIR/*/data', '/files/**/archive', '~/private']}
    effect: deny
tests:
  - {call: {}, expect: deny, rule: out}
  - {call: {parameters: {x: null}}, expect: deny, rule: in}
  - {call: {parameters: {x: 3}}, expect: deny, rule: out}
  - {call: {parameters: {x: 'DIR/a/data/x'}}, expect: flag}
  - {call: {parameters: {x: 'DIR/link/data/x'}}, expect: deny}
  - {call: {parameters: {x: 'a/data/../other'}}, expect: deny}
  - {call: {parameters: {x: 'a/data'}}, expect: flag}
  - {call: {parameters: {x: '/files/archive'}}, expect: flag}
  - {call: {parameters: {x: '/files/a/b/archive/file'}}, expect: flag}
  - {call: {parameters: {x: '/files/a/b/archives'}}, expect: deny}
  - {call: {parameters: {x: 'HOME/private/file'}}, expect: flag}
"#;
    f.put(
        "paths",
        &sample
            .replace("DIR", f.0.to_str().unwrap())
            .replace("HOME", std::env::home_dir().unwrap().to_str().unwrap()),
    );
    f.run(&["test", "paths"], 0);
}

#[test]
#[cfg(unix)]
fn allowed_folder_behind_a_link() {
    let f = Files::new();
    let dir = f.0.canonicalize().unwrap();
    let dir = dir.to_str().unwrap();
    fs::create_dir_all(f.0.join("real/x")).unwrap();
    for (target, name) in [("real", "alias"), ("/", "*")] {
        std::os::unix::fs::symlink(target, f.0.join(name)).unwrap();
    }
    let policy = r#"schema_version: 2
policy_id: links
rules:
  - rule_id: out
    conditions: {field: parameters.x, operator: outside, value: ['DIR/alias/x', 'DIR/*/data']}
    effect: deny
tests:
  - {call: {parameters: {x: 'DIR/alias/x/file'}}, expect: allow}
  - {call: {parameters: {x: 'DIR/real/x/file'}}, expect: allow}
  - {call: {parameters: {x: 'DIR/real/data/file'}}, expect: allow}
  - {call: {parameters: {x: 'DIR/real/other'}}, expect: deny}
  - {call: {parameters: {x: '/data/file'}}, expect: deny}
"#;
    f.put("links", &policy.replace("DIR", dir));
    f.run(&["test", "links"], 0);
    // These two read the policy for each call. An agent could change the link in between.
    for (path, answer, code) in [("alias/x", "deny", 3), ("real/data", "allow", 0)] {
        let x = format!("{dir}/{path}/file");
        f.put("call", &format!(r#"{{"parameters":{{"x":"{x}"}}}}"#));
        f.run(&["evaluate", "-policy", "links", "-call", "call"], code);
        f.put(
            "call",
            &format!(r#"{{"tool_name":"T","tool_input":{{"x":"{x}"}}}}"#),
        );
        let hook = Command::new(env!("CARGO_BIN_EXE_tg"))
            .current_dir(&f.0)
            .args(["hook", "-policy", "links"])
            .stdin(fs::File::open(f.0.join("call")).unwrap())
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&hook.stdout);
        let expected = format!(r#""permissionDecision":"{answer}""#);
        assert!(out.contains(&expected), "{path}: {hook:?}");
    }
}

#[test]
fn sql_examples() {
    let f = Files::new();
    for db in ["mysql", "postgres", "sqlserver", "sqlite"] {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../policies/sql/{db}.yaml"));
        let path = path.to_str().unwrap();
        assert_eq!(f.run(&["test", path], 0).matches(": ok ").count(), 25);
        assert_eq!(f.run(&["lint", "-policy", path], 0).trim(), "[]");
    }
}

/// Coverage asks which tools have a policy. It needs no plug-in and starts none.
#[test]
fn coverage_without_plugins() {
    let f = Files::new();
    f.put("calls.jsonl", "{\"tool_name\":\"image\"}\n");
    let rule = "scope: {tool_names: [image]}\nrules:\n  - {rule_id: r, effect: deny, conditions:";
    for text in [
        format!("schema_version: 2\npolicy_id: p\n{rule} {{plugin: {{name: absent, fields: [tool_name]}}}}}}\n"),
        format!("schema_version: 2\npolicy_id: p\n{rule} {{llm_classify: {{prompt_field: parameters.text, forbidden: [x]}}}}}}\n"),
    ] {
        f.put("p.yaml", &text);
        let command = "coverage -policy p.yaml -calls calls.jsonl -min-coverage 90";
        f.run(&command.split(' ').collect::<Vec<_>>(), 0);
        if text.contains("absent") {
            for (name, code) in [("absent", 0), ("other", 2)] {
                let plugin = format!("{name}={}", env!("CARGO_BIN_EXE_tg"));
                let command = format!("{command} -plugin {plugin}");
                f.run(&command.split(' ').collect::<Vec<_>>(), code);
            }
        }
    }
    // A rule with a removed check counts for no call.
    f.put("p.yaml", "schema_version: 1\npolicy_id: p\nrules:\n  - {rule_id: r, effect: deny, conditions: {field: reversibility, operator: eq, value: irreversible}}\n");
    f.run(
        &["coverage", "-policy", "p.yaml", "-calls", "calls.jsonl"],
        1,
    );
}

#[test]
fn letters_outside_ascii() {
    let f = Files::new();
    let put = |rest: &str| {
        f.put("p.yaml", &format!("schema_version: 1\npolicy_id: p\nscope: {{tool_names: [ΣΟΣ]}}\nrules:\n  - {{rule_id: r, effect: deny, {rest}}}\n"));
    };
    // A policy governs its tools even while every rule is off.
    put("enabled: false, conditions: {field: parameters.n, operator: exists}");
    for (tool, code) in [("σοσ", 0), ("σοτ", 3)] {
        f.put("calls.jsonl", &format!("{{\"tool_name\":\"{tool}\"}}"));
        let command = "coverage -policy p.yaml -calls calls.jsonl -min-coverage 90";
        f.run(&command.split(' ').collect::<Vec<_>>(), code);
    }
    put("conditions: {http_classify: {url_field: parameters.url, require: {denied_hosts: [straße.example, ᾳ.example]}}}");
    for (host, code) in [
        ("STRAẞE.example", 3),
        ("ᾼ.example", 3),
        ("strase.example", 0),
    ] {
        f.put(
            "call.json",
            &format!("{{\"tool_name\":\"σοσ\",\"parameters\":{{\"url\":\"https://{host}/\"}}}}"),
        );
        f.run(
            &["evaluate", "-policy", "p.yaml", "-call", "call.json"],
            code,
        );
    }
    put("conditions: {llm_classify: {prompt_field: parameters.text, forbidden: [ΣΟΣ, σοσ]}}");
    assert!(f
        .run(&["lint", "-policy", "p.yaml"], 6)
        .contains("forbidden[1] is duplicate"));
}

#[test]
fn same_location_and_warning() {
    let f = Files::new();
    f.put(
        "install.yaml",
        "install_version: 1\npolicies: [fruit.yaml]\nagents: {claude: {agent_id: local}}\n",
    );
    for (v, bad, line, lint_code) in [
        (
            2,
            "field: context.verified.oder_total\n          operator: exists",
            8,
            6,
        ),
        (2, "field: [parameters.x]\n          operator: exists", 8, 1),
        (
            2,
            "field: parameters.x\n          operator: eq\n          value: x\n          and: []",
            11,
            1,
        ),
        (
            2,
            "field: parameters.x\n          operator: regex\n          value: '['",
            10,
            6,
        ),
        (2, "field: parameters.x\n          operator: typo", 9, 6),
        (2, "field: parameters.x\n          operator: eq\n          value: .nan", 10, 1),
        (2, "plugin:\n            name: filter\n            fields: [tool_name, tool_name]", 10, 1),
        (2, "plugin:\n            name: filter\n            fields: [tool_name]\n            settings: 7", 11, 1),
        (2, "field: parameters.x\n          operator: regex\n          value: '[\\${pair}]'", 10, 6),
        (2, "field: parameters.x\n          operator: in\n          value: '${unknown}'", 10, 6),
        (2, "field: parameters.x\n          operator: gt_field\n          value: context.verified.oder_total",10,6),
        (2, "field: parameters.x\n          operator: inside\n          value: [relative]",10,6),
        (
            1,
            "field: context.verified.oder_total\n          operator: exists",
            0,
            0,
        ),
    ] {
        f.put("fruit.yaml", &format!("schema_version: {v}\npolicy_id: fruit\nscope: {{tool_groups: [fruit]}}\nrules:\n  - rule_id: r\n    effect: flag\n    conditions:\n      and:\n        - {bad}\n"));
        let rc = if v == 1 { 0 } else { 1 };
        let reports = [
            f.run(&["lint", "-policy", "fruit.yaml"], lint_code),
            f.run(&["test", "fruit.yaml"], rc),
            f.run(&["apply", "-dir", ".", "-dry-run"], rc),
        ];
        if bad.contains("oder_total") {
            for msg in &reports {
                assert!(msg.contains("references unknown field") && msg.contains("oder_total"),"{msg}");
            }
        }
        let compiled = f.run(&["compile", "-o", "out.tgp", "fruit.yaml"], rc);
        for msg in reports.iter().chain([&compiled]) {
            if v == 2 {
                assert!(msg.contains(&format!("fruit.yaml:{}:", line + 1)), "{msg}");
            }
        }
    }
}

#[test]
fn definition_and_test_lines() {
    let f = Files::new();
    f.put(
        "install.yaml",
        "install_version: 1\npolicies: [doc.yaml]\nagents: {claude: {agent_id: local}}\n",
    );
    for (extra, code) in [
        ("lists:\n  ok: [a]\n  wrong: [1]", 1),
        ("patterns:\n  ok: a\n  wrong: [1]", 1),
        ("patterns:\n  ok: a\n  wrong: '['", 6),
        ("patterns:\n  ok: a\n  wrong: '['\nrules: [{effect: deny, conditions: {field: tool_name, operator: regex, value: '${wrong}'}}]",6),
        ("tests:\n  - {call: example, expect: allow}\n  - call: example", 1),
        ("tests:\n  - {call: example, expect: allow}\n  - {}", 1),
        ("tests:\n  - {call: example, expect: allow}\n  - 123", 1),
        ("scope: {tool_names: [\n  a,\n  [b]]}", 1),
        ("tests:\n  - call: example\n    expect: wrong", 1),
        ("tests:\n  - call: example\n    expect: [allow]", 1),
        (
            "tests:\n  - call: example\n    typo: 3\n    expect: allow",
            1,
        ),
    ] {
        f.put(
            "doc.yaml",
            &format!("schema_version: 2\npolicy_id: x\n{extra}\n"),
        );
        for msg in [
            f.run(&["lint", "-policy", "doc.yaml"], code),
            f.run(&["compile", "-o", "bad.tgp", "doc.yaml"], 1),
            f.run(&["test", "doc.yaml"], 1),
            f.run(&["apply", "-dir", ".", "-dry-run"], 1),
        ] {
            assert!(msg.contains("doc.yaml:5:"), "{msg}");
        }
    }
}

#[test]
fn failing_test_points_to_expectation() {
    let f = Files::new();
    for (expectation, line) in [("deny", 5), ("allow", 6)] {
        f.put("example.yaml", &format!("schema_version: 2\npolicy_id: x\ntests:\n  - call: example\n    expect: {expectation}\n    rule: absent\n"));
        let msg = f.run(&["test", "example.yaml"], 3);
        assert!(msg.contains(&format!("example.yaml:{line}:")), "{msg}");
    }
}
