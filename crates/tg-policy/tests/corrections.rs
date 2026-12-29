use tg_policy::{parse_policy_str, policy_set_hash, Value};

fn source(v: u8, cond: &str) -> String {
    format!("schema_version: {v}\npolicy_id: fruit\nversion: 1\nscope: {{tool_groups: [fruit]}}\nrules:\n  - rule_id: color\n    effect: flag\n    citation: {{excerpt: review}}\n    conditions: {cond}\n")
}
#[test]
fn timestamps() {
    let text = source(
        1,
        "\n      field: parameters.x\n      operator: eq\n      value: DATE",
    )
    .replace("tool_groups: [fruit]", "intentionally_global: true");
    for (raw, canon, scalar, meta) in [
        (
            "2025-01-01T12:34:56,789Z",
            "2025-01-01T12:34:56.789Z",
            "c807f5c2c7e0dd9acc63ca4e47af61bb9c838736154be27a977faaa8c5c83210",
            "60260557931410b31bb703727da248d974736bdbc6caa32ae5f20a6b4012ee12",
        ),
        (
            "2025-01-01T12:34:56+01:60",
            "2025-01-01T12:34:56+02:00",
            "7ca91ba58a6dfc32c22777525b38b629900b3b9881c0d22b50467727f700afcf",
            "b03a0774dc561e4b643e2b27db76342d786144e33f53e706398d4b008539dcfb",
        ),
    ] {
        let p = parse_policy_str(&text.replace("DATE", raw), "p").unwrap();
        assert_eq!(
            p.rules[0].conditions.value,
            Some(Value::String(canon.into()))
        );
        assert_eq!(policy_set_hash(&[p]), format!("sha256:{scalar}"));
        for q in ["", "'"] {
            let p = parse_policy_str(
                &format!("{}created_at: {q}{raw}{q}\n", text.replace("DATE", "a")),
                "p",
            )
            .unwrap();
            assert_eq!(p.created_at, canon);
            assert_eq!(policy_set_hash(&[p]), format!("sha256:{meta}"));
        }
    }
}

use tg_policy::pattern::{compile_pattern, eval_prog, eval_table, CompiledPattern};
#[test]
fn patterns() {
    for quick in [true, false] {
        for (pat, s, yes) in [
            (r"\p{Cs}", "a", false),
            (r"\P{Surrogate}", "a", true),
            (r"[a\p{Surrogate}]", "a", true),
            (r"\x{d800}", "a", false),
            (r"[\x{d800}-\x{ffff}]", "�", true),
            (r"[\x{61}-\x{dfff}]", "a", true),
            (r"[\x{d800}-\x{dfff}a]", "a", true),
            (r"[^\x{d800}]", "a", true),
        ] {
            let result = match compile_pattern(pat, quick).unwrap() {
                CompiledPattern::Table(t) => eval_table(&t, s.as_bytes()),
                CompiledPattern::Prog(p) => eval_prog(&p, s.as_bytes()),
            };
            assert_eq!(result, yes, "{pat}");
        }
        assert!(compile_pattern("((a{50}){21}){0}", quick).is_err());
        assert!(compile_pattern(r"[\x{DFFF}-\x{D800}]", quick).is_err());
    }
}
#[test]
fn depth() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            for (atom, ok) in [("abc", true), ("a|b", true), ("a*", false), ("a(b)", false)] {
                let pat = format!("{}{atom}{}", "(".repeat(999), ")".repeat(999));
                for quick in [true, false] {
                    assert_eq!(compile_pattern(&pat, quick).is_ok(), ok, "{atom}");
                }
            }
            for n in [251, 999, 1000, 1001] {
                for (group, ok) in [("(", n < 1000), ("(?:", true)] {
                    let pat = format!("{}a{}", group.repeat(n), ")".repeat(n));
                    for quick in [true, false] {
                        assert_eq!(compile_pattern(&pat, quick).is_ok(), ok, "{group} {n}");
                    }
                }
            }
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn references_in_classes() {
    for pat in [r"^[\${pair}]$", r"[[:alpha:]\${pair}]", r"\Q\${pair}\E"] {
        let text = source(
            2,
            &format!("{{field: parameters.x, operator: regex, value: '{pat}'}}"),
        );
        let p = parse_policy_str(&format!("{text}lists: {{pair: [a,b]}}\n"), "p").unwrap();
        assert!(tg_policy::validate_policy(&p).is_err(), "{pat}");
        let p =
            parse_policy_str(&text.replace("schema_version: 2", "schema_version: 1"), "p").unwrap();
        assert!(tg_policy::lint(&[p])
            .iter()
            .any(|f| f.rule_id == "ref-in-class-or-quote"));
    }
    // Version 1 has no references: this is the end of a line and a bracket.
    let text = source(
        1,
        "{field: parameters.x, operator: regex, value: '(?m)a${'}",
    );
    let p = parse_policy_str(&text, "p").unwrap();
    assert!(tg_policy::lint(&[p])
        .iter()
        .all(|f| f.rule_id != "ref-in-class-or-quote"));
}

use tg_policy::{lint::lint_policy, validate_policy};
#[test]
fn unknown_and_free_fields() {
    for v in [1, 2] {
        for name in [
            "context.verified.oder_total",
            "context.verified.agent_velocity.token_cont_24h",
            "context.session_state.typo",
            "context.verfied.x",
        ] {
            let p = parse_policy_str(
                &source(v, &format!("{{field: {name}, operator: exists}}")),
                "p",
            )
            .unwrap();
            assert!(lint_policy(&p)
                .iter()
                .any(|f| f.severity == "warn" && f.message.contains(name)));
            assert_eq!(validate_policy(&p).is_ok(), v == 1);
        }
        for name in [
            "parameters.oder_total",
            "context.agent_supplied.oder_total",
            "context.metadata.other",
            "context.verified.order_total",
            "context.session_state.actions_in_session",
            "tool_name",
        ] {
            let p = parse_policy_str(
                &source(v, &format!("{{field: {name}, operator: exists}}")),
                "p",
            )
            .unwrap();
            validate_policy(&p).unwrap();
            assert!(!lint_policy(&p).iter().any(|f| f.severity == "warn"));
        }
    }
}
#[test]
fn malformed_conditions() {
    for key in ["and: []", "or: []", "not: null", "and: null"] {
        for suffix in ["", "\n      field: parameters.x\n      operator: exists"] {
            let text = source(2, &format!("\n      {key}{suffix}"));
            let err = parse_policy_str(&text, "p")
                .and_then(|p| validate_policy(&p))
                .unwrap_err();
            assert!(err.to_string().contains("p:10:"), "{err}");
        }
    }
}
#[test]
fn lint_semantics() {
    for op in [
        "not_in, value: [a]",
        "not_contains, value: a",
        "exists, value: false",
    ] {
        let p = parse_policy_str(
            &source(1, &format!("{{field: parametres.x, operator: {op}}}")),
            "p",
        )
        .unwrap();
        assert!(lint_policy(&p)
            .iter()
            .any(|f| f.rule == "unknown-field-prefix"
                && f.message.contains("matches")
                && !f.message.contains("never")));
    }
    let unsupported = parse_policy_str(
        &source(1, "{field: parametres.x, operator: not_exists}"),
        "p",
    )
    .unwrap();
    assert!(lint_policy(&unsupported)
        .iter()
        .any(|f| f.rule == "unknown-field-prefix" && f.message.contains("unsupported")));
    for (field, a, b, conflict) in [
        ("tool_name", "abc", "xyz", true),
        ("context.verified.order_total", "1", "2", true),
        ("tool_name", "abc", "abc", false),
        ("parameters.x", "abc", "xyz", false),
        ("content.categories", "abc", "xyz", false),
        ("tool_name", "1", "'1.0'", false),
    ] {
        let eq = |v: &str| format!("{{field: {field}, operator: eq, value: {v}}}");
        let condition = format!("{{and: [{}, {}]}}", eq(a), eq(b));
        let p = parse_policy_str(&source(1, &condition), "p").unwrap();
        assert_eq!(
            lint_policy(&p)
                .iter()
                .any(|f| f.rule == "contradictory-equality"),
            conflict
        );
    }
}
#[test]
fn short_errors() {
    for (op, s) in [("regex", "["), ("regex", "("), ("gt", "x")] {
        let val = "ä".repeat(5000) + s;
        let p = parse_policy_str(
            &source(
                1,
                &format!("{{field: parameters.x, operator: {op}, value: '{val}'}}"),
            ),
            "p",
        )
        .unwrap();
        let msg = validate_policy(&p).unwrap_err().to_string();
        assert!(msg.contains(&"ä".repeat(80)) && !msg.contains(&"ä".repeat(81)) && msg.len() < 600);
        assert!(lint_policy(&p).iter().all(|f| f.message.len() < 600));
    }
}

#[test]
fn refund_examples_match_the_published_rule() {
    let yaml = include_str!("../../../policies/refund_cap_strict.yaml");
    let readme = include_str!("../../../policies/README.md");
    let policy = parse_policy_str(yaml, "refund").unwrap();
    let Some(Value::String(pattern)) = &policy.rules[1].conditions.value else {
        panic!("expected a pattern")
    };
    let CompiledPattern::Prog(prog) = compile_pattern(pattern, true).unwrap() else {
        panic!("expected a program")
    };
    for (text, matched) in [
        ("fee=$100", true),
        ("$10,", true),
        ("$ 100", false),
        ("100", false),
    ] {
        assert_eq!(eval_prog(&prog, text.as_bytes()), matched);
        assert!(
            yaml.contains(text) && readme.contains(text),
            "missing example {text}"
        );
    }
}
