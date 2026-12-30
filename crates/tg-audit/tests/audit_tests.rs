use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Cursor};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tg_audit::{
    canonical, export_file, export_reader, marshal_record, needs_record_separator,
    new_decision_receipt, parse_trace_go_json, rotation_set_oldest_first, sha256_prefixed,
    stamp_provenance, trace_hash, verify, verify_file, verify_trace_hash, Citation, DeepEvalRecord,
    ExportFilter, RuleResult, Timestamp, Trace, Writer, ACTION_ALLOWED, ACTION_ALLOWED_SHADOW,
    ACTION_DENIED, ACTION_ESCALATED, ACTION_FLAGGED, CANONICAL_VERSION_V2, DECISION_ALLOWED,
    DECISION_DENIED, DECISION_ESCALATED, DECISION_FLAGGED, EFFECT_ALLOW, EFFECT_DENY,
    EFFECT_ESCALATE, EFFECT_FLAG, MAX_TRACE_RECORD_BYTES, MODE_ENFORCEMENT,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tg-audit-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn golden_trace_v1() -> Trace {
    Trace {
        trace_id: "trace-test-001".to_string(),
        timestamp: Timestamp::parse_rfc3339("2026-05-21T19:43:00Z").unwrap(),
        org_id: "org-acme".to_string(),
        envelope_id: "env-9001".to_string(),
        agent_id: "clinical-triage-agent-v1".to_string(),
        agent_version: "1.4.0".to_string(),
        session_id: "sess-abc".to_string(),
        turn_number: 3,
        tool_name: "patient_lookup".to_string(),
        tool_group: "phi-read".to_string(),
        amount: 0.0,
        decision: DECISION_DENIED.to_string(),
        action_taken: ACTION_DENIED.to_string(),
        decision_reason: "Denied by: [r-001] pii-boundary (effect: deny)".to_string(),
        mode: MODE_ENFORCEMENT.to_string(),
        policies_matched: 2,
        rules_evaluated: 4,
        rules_triggered: 1,
        rule_results: Some(vec![RuleResult {
            rule_id: "r-001".to_string(),
            rule_name: "block-phi-egress".to_string(),
            policy_id: "pol-pii-boundary".to_string(),
            policy_version: 3,
            matched: true,
            effect: EFFECT_DENY.to_string(),
            severity: "critical".to_string(),
            citation: Citation::default(),
            details: String::new(),
        }]),
        is_near_miss: false,
        escalated_to: String::new(),
        trace_hash: "deadbeef".to_string(),
        previous_trace_hash: "cafebabe".to_string(),
        signed_by: "proxy-1".to_string(),
        evaluation_duration_ms: 12.4,
        deep_eval_result: Some(DeepEvalRecord {
            status: "ok".to_string(),
            model: "gemma4:e4b".to_string(),
            prompt_template_version: "v1".to_string(),
            prompt_sha256: "abc123".to_string(),
            confidence_threshold: 0.6,
            reported_confidence: 0.91,
            decision: "deny".to_string(),
            reasoning: "Patient has documented penicillin allergy; outbound looked clean to deterministic rule but model flagged a contraindication.".to_string(),
            tokens_in: 420,
            tokens_out: 80,
            elapsed_ms: 870,
            error_class: String::new(),
            fail_mode_applied: "closed".to_string(),
            downgrade_applied: true,
            fail_closed_triggered: false,
            temperature: 0.0,
        }),
        ..Trace::default()
    }
}

fn golden_trace_v2() -> Trace {
    let mut tr = golden_trace_v1();
    tr.canonical_version = CANONICAL_VERSION_V2.to_string();
    tr.engine_version = "v0.8.0-test".to_string();
    tr.policy_set_hash = format!("sha256:{}", "a".repeat(64));
    tr.schema_version = CANONICAL_VERSION_V2.to_string();
    tr.amount_parse_status = "ok".to_string();
    let cit = Citation {
        document_id: "policy-handbook".to_string(),
        document_title: String::new(),
        section: "4.2".to_string(),
        page: 17,
        line: 9,
        excerpt: "PHI export requires approval.".to_string(),
    };
    {
        let rr = tr.rule_results.as_mut().unwrap();
        rr[0].citation = cit.clone();
        rr[0].details = "matched protected data class".to_string();
    }
    tr.applied_rule_results = tr.rule_results.clone().unwrap();
    tr.primary_citation = Some(cit.clone());
    tr.applied_primary_citation = Some(cit);
    tr.suggested_response = "Request supervisor approval.".to_string();
    tr
}

fn make_v1_trace(trace_id: &str, env_id: &str, prev_hash: &str, ts: Timestamp) -> Trace {
    let mut tr = Trace {
        trace_id: trace_id.to_string(),
        envelope_id: env_id.to_string(),
        timestamp: ts,
        decision: DECISION_ALLOWED.to_string(),
        action_taken: ACTION_ALLOWED.to_string(),
        previous_trace_hash: prev_hash.to_string(),
        ..Trace::default()
    };
    tr.trace_hash = trace_hash(&tr).unwrap();
    tr
}

fn make_v2_trace(
    trace_id: &str,
    ts: Timestamp,
    action: &str,
    policies: &[&str],
    prev_hash: &str,
) -> Trace {
    let (decision, effect) = match action {
        ACTION_DENIED | ACTION_ALLOWED_SHADOW => (DECISION_DENIED, EFFECT_DENY),
        ACTION_ESCALATED => (DECISION_ESCALATED, EFFECT_ESCALATE),
        ACTION_FLAGGED => (DECISION_FLAGGED, EFFECT_FLAG),
        _ => (DECISION_ALLOWED, EFFECT_ALLOW),
    };
    let rules: Vec<RuleResult> = policies
        .iter()
        .enumerate()
        .map(|(i, pid)| RuleResult {
            rule_id: format!("{trace_id}-rule-{}", (b'a' + i as u8) as char),
            policy_id: (*pid).to_string(),
            policy_version: 1,
            matched: true,
            effect: effect.to_string(),
            ..RuleResult::default()
        })
        .collect();

    let mut tr = Trace {
        trace_id: trace_id.to_string(),
        timestamp: ts,
        envelope_id: format!("env-{trace_id}"),
        agent_id: "agent-export".to_string(),
        session_id: "session-export".to_string(),
        org_id: "org-export".to_string(),
        tool_name: "tool-export".to_string(),
        tool_group: "group-export".to_string(),
        decision: decision.to_string(),
        action_taken: action.to_string(),
        mode: MODE_ENFORCEMENT.to_string(),
        previous_trace_hash: prev_hash.to_string(),
        rule_results: if rules.is_empty() { None } else { Some(rules) },
        ..Trace::default()
    };
    stamp_provenance(
        &mut tr,
        "v0.8.1-test",
        &format!("sha256:{}", "e".repeat(64)),
    )
    .unwrap();
    tr.trace_hash = trace_hash(&tr).unwrap();
    tr
}

fn to_jsonl(traces: &[Trace]) -> Vec<u8> {
    let mut out = Vec::new();
    for tr in traces {
        out.extend_from_slice(&marshal_record(tr).unwrap());
        out.push(b'\n');
    }
    out
}

#[test]
fn canonical_v1_matches_081_golden_bytes() {
    const WANT_V1: &str = r#"{"_canonical_v":"v1","trace_id":"trace-test-001","timestamp":"2026-05-21T19:43:00Z","org_id":"org-acme","envelope_id":"env-9001","agent_id":"clinical-triage-agent-v1","agent_version":"1.4.0","session_id":"sess-abc","turn_number":3,"tool_name":"patient_lookup","tool_group":"phi-read","amount_cents":0,"decision":"denied","action_taken":"denied","decision_reason":"Denied by: [r-001] pii-boundary (effect: deny)","mode":"enforcement","policies_matched":2,"rules_evaluated":4,"rules_triggered":1,"rule_results":[{"rule_id":"r-001","rule_name":"block-phi-egress","policy_id":"pol-pii-boundary","policy_version":3,"matched":true,"effect":"deny","severity":"critical"}],"is_near_miss":false,"escalated_to":"","trace_hash":"deadbeef","previous_trace_hash":"cafebabe","signed_by":"proxy-1","evaluation_duration_micros":12400,"deep_eval":{"status":"ok","model":"gemma4:e4b","prompt_template_version":"v1","prompt_sha256":"abc123","confidence_threshold_bp":6000,"reported_confidence_bp":9100,"decision":"deny","reasoning":"Patient has documented penicillin allergy; outbound looked clean to deterministic rule but model flagged a contraindication.","tokens_in":420,"tokens_out":80,"elapsed_ms":870,"error_class":"","fail_mode_applied":"closed","downgrade_applied":true}}"#;
    let got = canonical(&golden_trace_v1()).unwrap();
    assert_eq!(std::str::from_utf8(&got).unwrap(), WANT_V1);
}

#[test]
fn canonical_v2_matches_081_golden_sha256() {
    let got = canonical(&golden_trace_v2()).unwrap();
    let digest = sha256_prefixed(&got);
    assert_eq!(
        digest,
        "sha256:2ffea428c3f9d3323a111707b6b95bda394ca9786732236931dcadc79244925e"
    );
}

#[test]
fn canonical_no_html_escape_and_v1_rule_sorting() {
    let mut tr = golden_trace_v1();
    tr.decision_reason =
        "User asked for <patient_name> & <ssn>\u{2028}\u{2029}\x08\x0c".to_string();
    let out = String::from_utf8(canonical(&tr).unwrap()).unwrap();
    assert!(out.contains("<patient_name> & <ssn>"));
    assert!(!out.contains("\\u003c"));
    assert!(out.contains("\\u2028\\u2029\\b\\f"));

    let mut tr2 = golden_trace_v1();
    tr2.rule_results = Some(vec![
        RuleResult {
            rule_id: "z-99".to_string(),
            policy_id: "pol-late".to_string(),
            ..RuleResult::default()
        },
        RuleResult {
            rule_id: "a-01".to_string(),
            policy_id: "pol-early".to_string(),
            ..RuleResult::default()
        },
        RuleResult {
            rule_id: "m-50".to_string(),
            policy_id: "pol-mid".to_string(),
            ..RuleResult::default()
        },
    ]);
    let s = String::from_utf8(canonical(&tr2).unwrap()).unwrap();
    let ia = s.find("\"a-01\"").unwrap();
    let im = s.find("\"m-50\"").unwrap();
    let iz = s.find("\"z-99\"").unwrap();
    assert!(ia < im && im < iz);
}

#[test]
fn canonical_v2_negative_zero_roundtrip() {
    let mut tr = golden_trace_v2();
    tr.amount = -0.0_f64;
    tr.trace_hash = trace_hash(&tr).unwrap();
    let wire = marshal_record(&tr).unwrap();
    let s = std::str::from_utf8(&wire).unwrap();
    assert!(s.contains("\"amount\":-0,"), "wire JSON lost -0: {s}");
    let decoded = parse_trace_go_json(&wire).unwrap();
    assert_eq!(decoded.amount.to_bits(), (-0.0_f64).to_bits());
    assert!(verify_trace_hash(&decoded).unwrap());
}

#[test]
fn canonical_version_validation_and_tamper_detection() {
    // v1 rejects v2-only fields
    let mut legacy = golden_trace_v1();
    legacy.applied_rule_results = vec![RuleResult {
        rule_id: "forged".to_string(),
        ..RuleResult::default()
    }];
    assert!(canonical(&legacy).is_err());

    let mut legacy_status = golden_trace_v1();
    legacy_status.amount_parse_status = "invalid_fail_closed".to_string();
    assert!(canonical(&legacy_status).is_err());

    let mut unknown = golden_trace_v1();
    unknown.canonical_version = "v99".to_string();
    assert!(canonical(&unknown).is_err());

    let mut incomplete = golden_trace_v1();
    incomplete.canonical_version = CANONICAL_VERSION_V2.to_string();
    incomplete.schema_version = CANONICAL_VERSION_V2.to_string();
    assert!(canonical(&incomplete).is_err());

    // v2 rule order tamper breaks hash
    let mut tr = golden_trace_v2();
    let mut second = tr.rule_results.as_ref().unwrap()[0].clone();
    second.rule_id = "r-002".to_string();
    tr.rule_results.as_mut().unwrap().push(second);
    tr.applied_rule_results = tr.rule_results.clone().unwrap();
    tr.trace_hash = trace_hash(&tr).unwrap();
    assert!(verify_trace_hash(&tr).unwrap());
    tr.rule_results.as_mut().unwrap().reverse();
    assert!(!verify_trace_hash(&tr).unwrap());
}

#[test]
fn verify_repo_fixtures() {
    let root = repo_root();

    let ok_path = root.join("examples/decisions_chain.jsonl");
    let ok_rep = verify_file(&ok_path).unwrap();
    assert!(ok_rep.intact, "examples/decisions_chain.jsonl: {ok_rep:?}");
    assert_eq!(ok_rep.records, 3);
    assert_eq!(ok_rep.first_trace_id, "trc-0001");
    assert_eq!(
        ok_rep.tail_hash,
        "sha256:304500721d6e317ba21af70332f6fff98764d8d9fcae683af6e59fa023bd6be6"
    );

    let old = verify_file(&root.join("api/fixtures/v070-hook.jsonl")).unwrap();
    assert!(old.intact && old.records == 3, "{old:?}");

    let downgrade_path = root.join("api/fixtures/v2-then-v070-hook.jsonl");
    let down_rep = verify_file(&downgrade_path).unwrap();
    assert!(!down_rep.intact);
    assert_eq!(down_rep.records, 1);
    assert_eq!(down_rep.first_failure_at, 2);
    assert!(down_rep
        .failure_reason
        .contains("canonical version downgrade from v2 to v1"));
}

#[test]
fn verify_streaming_all_cases() {
    let base = Timestamp::parse_rfc3339("2026-08-25T12:00:00Z").unwrap();

    // Empty stream
    let rep = verify(Cursor::new(b""));
    assert!(rep.intact && rep.records == 0);

    // Mixed v1 -> v2 upgrade chain
    let v1 = make_v1_trace("v1", "env-v1", "", base);
    let v2 = make_v2_trace(
        "v2",
        Timestamp::parse_rfc3339("2026-08-25T12:00:01Z").unwrap(),
        ACTION_DENIED,
        &["pol-1"],
        &v1.trace_hash,
    );
    let rep = verify(Cursor::new(to_jsonl(&[v1.clone(), v2.clone()])));
    assert!(rep.intact && rep.records == 2 && rep.tail_hash == v2.trace_hash);

    // Detached suffix (non-empty previous_trace_hash on line 1)
    let rep = verify(Cursor::new(to_jsonl(std::slice::from_ref(&v2))));
    assert!(!rep.intact && rep.first_failure_at == 1);
    assert!(rep.failure_reason.contains("genesis previous_trace_hash"));

    // Broken link
    let bad_link = make_v1_trace("t2", "env-2", "sha256:wrong", base);
    let rep = verify(Cursor::new(to_jsonl(&[v1.clone(), bad_link])));
    assert!(!rep.intact && rep.first_failure_at == 2);
    assert!(rep.failure_reason.contains("previous_trace_hash"));

    // Tampered hash
    let mut bad_hash = make_v1_trace("t2", "env-2", &v1.trace_hash, base);
    bad_hash.trace_hash.pop();
    bad_hash.trace_hash.push('x');
    let rep = verify(Cursor::new(to_jsonl(&[v1, bad_hash])));
    assert!(!rep.intact && rep.first_failure_at == 2);
    assert!(rep.failure_reason.contains("trace_hash"));

    // Malformed JSON
    let rep = verify(Cursor::new(b"not json\n"));
    assert!(!rep.intact && rep.first_failure_at == 1);

    // Decision receipt
    let receipt = new_decision_receipt(&v2).expect("valid v2 trace yields receipt");
    assert_eq!(receipt.receipt_version, "1");
    assert_eq!(
        receipt.receipt_uri,
        format!("urn:tool-guard:trace:v2:{}", v2.trace_hash)
    );
}

#[test]
fn verify_and_export_4mib_size_boundary() {
    let base = Timestamp::parse_rfc3339("2026-08-25T00:00:00Z").unwrap();
    let mut tr = make_v1_trace("size-boundary", "env-size-boundary", "", base);
    tr.decision_reason = "x".to_string();
    tr.trace_hash = trace_hash(&tr).unwrap();
    let base_len = marshal_record(&tr).unwrap().len();

    // Exact 4 MiB record
    tr.decision_reason
        .push_str(&"x".repeat(MAX_TRACE_RECORD_BYTES - base_len));
    tr.trace_hash = trace_hash(&tr).unwrap();
    let exact = marshal_record(&tr).unwrap();
    assert_eq!(exact.len(), MAX_TRACE_RECORD_BYTES);

    for term in [&b"\n"[..], &b"\r\n"[..], &b""[..]] {
        let mut buf = exact.clone();
        buf.extend_from_slice(term);
        let rep = verify(Cursor::new(&buf));
        assert!(
            rep.intact && rep.records == 1,
            "failed for term {term:?}: {rep:?}"
        );

        let mut exported = Vec::new();
        export_reader(Cursor::new(&buf), &ExportFilter::default(), &mut exported).unwrap();
        assert_eq!(exported.len(), exact.len() + 1);
    }

    // 4 MiB + 1 byte rejected by marshal_record and verify
    tr.decision_reason.push('x');
    tr.trace_hash = trace_hash(&tr).unwrap();
    assert!(marshal_record(&tr).is_err());

    let mut over = exact;
    // Insert one byte inside decision_reason so JSON length is MAX + 1
    let pos = over.windows(5).position(|w| w == b"\"xxx\"").unwrap_or(50);
    over.insert(pos, b'x');
    assert_eq!(over.len(), MAX_TRACE_RECORD_BYTES + 1);
    over.push(b'\n');
    let rep = verify(Cursor::new(&over));
    assert!(!rep.intact && rep.first_failure_at == 1);
    assert!(rep.failure_reason.contains("record exceeds"));
}

#[test]
fn needs_record_separator_cases() {
    let tmp = TempDir::new("sep");
    for (name, bytes, want) in [
        ("empty", &b""[..], false),
        ("lf", &b"{}\n"[..], false),
        ("crlf", &b"{}\r\n"[..], false),
        ("eof", &b"{}"[..], true),
        ("cr", &b"{}\r"[..], true),
    ] {
        let p = tmp.path().join(name);
        fs::write(&p, bytes).unwrap();
        let mut f = File::open(&p).unwrap();
        assert_eq!(needs_record_separator(&mut f).unwrap(), want, "case {name}");
    }
}

#[test]
fn export_filters_rotation_and_snapshot_isolation() {
    let tmp = TempDir::new("export");
    let t1 = make_v2_trace(
        "t1",
        Timestamp::parse_rfc3339("2026-08-25T10:00:00Z").unwrap(),
        ACTION_ALLOWED,
        &["policy-a"],
        "",
    );
    let t2 = make_v2_trace(
        "t2",
        Timestamp::parse_rfc3339("2026-08-25T11:00:00Z").unwrap(),
        ACTION_DENIED,
        &["policy-b"],
        &t1.trace_hash,
    );
    let t3 = make_v2_trace(
        "t3",
        Timestamp::parse_rfc3339("2026-08-25T12:00:00Z").unwrap(),
        ACTION_DENIED,
        &["policy-b", "policy-c"],
        &t2.trace_hash,
    );
    let t4 = make_v2_trace(
        "t4",
        Timestamp::parse_rfc3339("2026-08-25T13:00:00Z").unwrap(),
        ACTION_FLAGGED,
        &["policy-c"],
        &t3.trace_hash,
    );

    let active = tmp.path().join("audit.jsonl");
    let rotated = tmp.path().join("audit.jsonl.1");
    // Preserve leading/trailing whitespace verbatim on export.
    let line1 = format!(
        "  {} ",
        String::from_utf8(marshal_record(&t1).unwrap()).unwrap()
    );
    let line2 = format!(
        "\t{}",
        String::from_utf8(marshal_record(&t2).unwrap()).unwrap()
    );
    fs::write(&rotated, format!("{line1}\n\n{line2}\n")).unwrap();
    fs::write(&active, to_jsonl(&[t3.clone(), t4.clone()])).unwrap();

    // Rotation order
    let set = rotation_set_oldest_first(&active).unwrap();
    assert_eq!(set, vec![rotated.clone(), active.clone()]);

    // Unfiltered preserves original bytes
    let mut all_out = Vec::new();
    export_file(&active, &ExportFilter::default(), &mut all_out).unwrap();
    let all_str = String::from_utf8(all_out).unwrap();
    let lines: Vec<&str> = all_str.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], line1);
    assert_eq!(lines[1], line2);

    // Filtered: since inclusive, until exclusive, policy OR, action OR
    let filter = ExportFilter::parse(
        Some("2026-08-25T11:00:00Z"),
        Some("2026-08-25T12:00:00Z"),
        &["policy-b,policy-c".to_string()],
        &["denied,flagged".to_string()],
    )
    .unwrap();
    let mut filtered = Vec::new();
    export_file(&active, &filter, &mut filtered).unwrap();
    let filtered_str = String::from_utf8(filtered).unwrap();
    let flines: Vec<&str> = filtered_str.lines().collect();
    assert_eq!(flines.len(), 1);
    assert_eq!(flines[0], line2);

    // Filter validation errors
    assert!(ExportFilter::parse(
        Some("2026-08-25T12:00:00Z"),
        Some("2026-08-25T12:00:00Z"),
        &[],
        &[]
    )
    .is_err());
    assert!(ExportFilter::parse(None, None, &[",".to_string()], &[]).is_err());
    assert!(ExportFilter::parse(None, None, &[], &["blocked".to_string()]).is_err());

    // Tampered file rejects before writing anything
    let bad = tmp.path().join("bad.jsonl");
    let mut tampered = t1.clone();
    tampered.action_taken = ACTION_DENIED.to_string();
    fs::write(&bad, to_jsonl(&[tampered])).unwrap();
    let mut out = Vec::new();
    assert!(export_file(&bad, &ExportFilter::default(), &mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn writer_chains_recovers_eof_and_enforces_lock_timeout() {
    let tmp = TempDir::new("writer");
    let log_path = tmp.path().join("decisions.jsonl");
    let writer = Writer::new(&log_path);

    let mut t1 = make_v2_trace(
        "w-1",
        Timestamp::parse_rfc3339("2026-08-25T10:00:00Z").unwrap(),
        ACTION_ALLOWED,
        &["pol-w"],
        "",
    );
    let h1 = writer.append(&mut t1).unwrap();
    assert_eq!(h1, t1.trace_hash);

    // Strip trailing newline to test EOF-terminated resumption.
    let mut raw = fs::read(&log_path).unwrap();
    assert_eq!(raw.pop(), Some(b'\n'));
    fs::write(&log_path, &raw).unwrap();

    let mut t2 = make_v2_trace(
        "w-2",
        Timestamp::parse_rfc3339("2026-08-25T10:00:01Z").unwrap(),
        ACTION_DENIED,
        &["pol-w"],
        "",
    );
    let h2 = writer.append(&mut t2).unwrap();
    assert_eq!(t2.previous_trace_hash, h1);
    assert_eq!(t2.trace_hash, h2);

    let rep = verify_file(&log_path).unwrap();
    assert!(rep.intact && rep.records == 2 && rep.tail_hash == h2);

    // Lock timeout when another handle holds <log>.lock
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(writer.lock_path())
        .unwrap();
    lock_file.try_lock().unwrap();
    let fast_writer = Writer::new(&log_path).with_lock_wait(Duration::from_millis(30));
    let mut t3 = t2.clone();
    let err = fast_writer.append(&mut t3).unwrap_err();
    assert!(
        err.to_string().contains("could not acquire lock"),
        "got: {err}"
    );
    lock_file.unlock().unwrap();

    // Refuse to append to broken chain
    let broken = tmp.path().join("broken.jsonl");
    fs::write(&broken, b"{\"broken\":true}\n").unwrap();
    let broken_writer = Writer::new(&broken);
    assert!(broken_writer.append(&mut t3).is_err());
}

/// Multi-process concurrency test: spawns 8 child processes of this test binary
/// writing simultaneously through Writer to the same audit log.
#[test]
fn writer_8_processes_concurrent_append() {
    if let Ok(log_path) = std::env::var("TG_AUDIT_CONCURRENT_CHILD_LOG") {
        let worker_id: usize = std::env::var("TG_AUDIT_CONCURRENT_WORKER")
            .unwrap()
            .parse()
            .unwrap();
        let writer = Writer::new(&log_path).with_lock_wait(Duration::from_secs(5));
        for i in 0..10usize {
            let mut tr = Trace {
                trace_id: format!("proc-{worker_id}-{i}"),
                timestamp: Timestamp::from_unix_utc(
                    1_756_116_000 + (worker_id * 100 + i) as i64,
                    0,
                )
                .unwrap(),
                org_id: "org-mp".to_string(),
                envelope_id: format!("env-{worker_id}-{i}"),
                agent_id: format!("agent-{worker_id}"),
                session_id: "sess-mp".to_string(),
                tool_name: "bash".to_string(),
                tool_group: "shell".to_string(),
                amount: (worker_id * 10 + i) as f64,
                amount_parse_status: "ok".to_string(),
                decision: DECISION_ALLOWED.to_string(),
                action_taken: ACTION_ALLOWED.to_string(),
                mode: MODE_ENFORCEMENT.to_string(),
                ..Trace::default()
            };
            stamp_provenance(&mut tr, "0.9.0", &format!("sha256:{}", "b".repeat(64))).unwrap();
            writer.append(&mut tr).expect("child writer append");
        }
        return;
    }

    let tmp = TempDir::new("mp8");
    let log_path = tmp.path().join("concurrent.jsonl");
    let exe = std::env::current_exe().unwrap();

    let mut children = Vec::new();
    for worker in 0..8usize {
        let child = Command::new(&exe)
            .arg("--exact")
            .arg("writer_8_processes_concurrent_append")
            .arg("--nocapture")
            .env("TG_AUDIT_CONCURRENT_CHILD_LOG", &log_path)
            .env("TG_AUDIT_CONCURRENT_WORKER", worker.to_string())
            .spawn()
            .expect("spawn worker process");
        children.push(child);
    }

    for mut child in children {
        let status = child.wait().expect("wait worker");
        assert!(status.success(), "worker exited with {status}");
    }

    let f = File::open(&log_path).unwrap();
    let rep = verify(BufReader::new(f));
    assert!(rep.intact, "concurrent 8-process chain broken: {rep:?}");
    assert_eq!(rep.records, 80);
}

#[test]
fn repeated_folded_fields_keep_go_null_and_array_semantics() {
    let raw = br#"{
        "agent_id":"a","AGENT_ID":null,"AGENT_TO\u212aENS_IN":12,
        "\u017feSSion_id":"s","parameters_redacted":[0,127,null,255],
        "primary_citation":{"document_id":"one"},"PRIMARY_CITATION":{"page":2},
        "rule_results":[null],"RULE_RESULTS":[{"POLICY_ID":"two"}],
        "other":[false,{"key":[1,{},[]]}]
    }"#;
    let trace = parse_trace_go_json(raw).unwrap();
    assert_eq!(trace.agent_id, "a");
    assert_eq!(trace.agent_tokens_in, 12);
    assert_eq!(trace.session_id, "s");
    assert_eq!(trace.parameters_redacted.unwrap(), [0, 127, 0, 255]);
    let citation = trace.primary_citation.unwrap();
    assert_eq!(citation.document_id, "one");
    assert_eq!(citation.page, 2);
    let rules = trace.rule_results.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].policy_id, "two");
}

#[test]
fn strings_replace_each_bad_byte_and_preserve_unpaired_escape_boundaries() {
    let raw = b"{\"agent_id\":\"a\xe2\x82z\\ud800\\u0062\\ud83d\\ude00\\udc00\"}";
    let t = parse_trace_go_json(raw).unwrap();
    assert_eq!(t.agent_id, "a\u{fffd}\u{fffd}z\u{fffd}b\u{1f600}\u{fffd}");
}

#[test]
fn writer_trims_torn_tail_and_leaves_other_damage_untouched() {
    let tmp = TempDir::new("torn");
    let ts = Timestamp::parse_rfc3339("2026-08-25T12:00:00Z").unwrap();

    // 1. Torn hook record alone (with trailing NUL bytes) is trimmed and new record appends cleanly.
    let alone = tmp.path().join("alone.jsonl");
    fs::write(
        &alone,
        b"{\"_canonical_v\":\"v2\",\"trace_id\":\"trc-99\",\"tool_name\":\"ba\0\0\0",
    )
    .unwrap();
    let w = Writer::new(&alone);
    let mut t1 = make_v2_trace("t1", ts, ACTION_ALLOWED, &["p1"], "");
    w.append(&mut t1).unwrap();
    let rep = verify_file(&alone).unwrap();
    assert!(rep.intact && rep.records == 1);

    // 2. Torn proxy record behind a good record is trimmed before next append.
    let mut good_bytes = fs::read(&alone).unwrap();
    good_bytes.extend_from_slice(b"{\"trace_id\":\"trc-partial\",\"agent_id\":\"a");
    fs::write(&alone, &good_bytes).unwrap();
    let mut t2 = make_v2_trace("t2", ts, ACTION_DENIED, &["p1"], "");
    w.append(&mut t2).unwrap();
    let rep = verify_file(&alone).unwrap();
    assert!(rep.intact && rep.records == 2);

    // 3. Torn record WITH trailing newline, wrong prefix, complete JSON, or behind damaged record stays untouched.
    for (name, content) in [
        ("with_nl", b"{\"trace_id\":\"trc-partial\n".as_slice()),
        ("wrong_prefix", b"{\"other\":\"trc-partial".as_slice()),
        ("complete_obj", b"{\"trace_id\":\"trc-1\"}".as_slice()),
        (
            "behind_bad",
            b"{\"broken\":true}\n{\"trace_id\":\"trc-2".as_slice(),
        ),
    ] {
        let p = tmp.path().join(name);
        fs::write(&p, content).unwrap();
        assert!(!tg_audit::trim_torn_tail(&p).unwrap(), "case {name}");
        assert_eq!(
            fs::read(&p).unwrap(),
            content,
            "case {name} must be untouched"
        );
        let mut t = make_v2_trace("tx", ts, ACTION_ALLOWED, &["p1"], "");
        assert!(
            Writer::new(&p).append(&mut t).is_err(),
            "case {name} must fail"
        );
        assert_eq!(
            fs::read(&p).unwrap(),
            content,
            "case {name} untouched after err"
        );
    }
}

#[test]
fn verify_allows_folded_keys_in_context_snapshot_and_rejects_in_schema() {
    let tmp = TempDir::new("folded_keys");
    let ts = Timestamp::parse_rfc3339("2026-08-25T12:00:00Z").unwrap();

    // 1. Folded-case keys inside free-form context_snapshot must pass verification.
    let ok_path = tmp.path().join("snapshot.jsonl");
    let mut t = make_v2_trace("t-snap", ts, ACTION_ALLOWED, &["p1"], "");
    t.context_snapshot = Some(
        serde_json::value::RawValue::from_string("{\"Name\":\"a\",\"name\":\"b\"}".to_string())
            .unwrap(),
    );
    Writer::new(&ok_path).append(&mut t).unwrap();
    let rep = verify_file(&ok_path).unwrap();
    assert!(rep.intact, "expected intact chain, got: {:?}", rep);
    assert_eq!(rep.records, 1);

    // 2. Duplicate folded schema key at top level must be rejected.
    let bad_path = tmp.path().join("dup_schema.jsonl");
    let raw = fs::read_to_string(&ok_path).unwrap();
    let tampered = raw.replacen(
        "\"decision\":\"allowed\"",
        "\"decision\":\"denied\",\"Decision\":\"allowed\"",
        1,
    );
    assert_ne!(raw, tampered);
    fs::write(&bad_path, tampered).unwrap();
    let bad_rep = verify_file(&bad_path).unwrap();
    assert!(
        !bad_rep.intact,
        "duplicate folded schema key must fail verify"
    );
}
