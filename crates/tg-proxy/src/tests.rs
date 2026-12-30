//! Unit and fault-injection tests for proxy behavior, including
//! audit integrity/rollback/rotation, escalation store & handlers, panic recovery,
//! rate limiting, velocity tracking, shadow operational invariants, and policy reload.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tg_audit::{
    marshal_record, stamp_provenance, trace_hash, verify_file, Timestamp, Trace,
    ACTION_ALLOWED_SHADOW, ACTION_DENIED, ACTION_ESCALATED, ACTION_FLAGGED,
    CANONICAL_TRACE_VERSION, DECISION_ALLOWED, DECISION_ESCALATED, DECISION_FLAGGED,
    MAX_TRACE_RECORD_BYTES,
};
use tg_engine::Facts;
use tg_policy::PolicyMode;

use crate::chain::{
    recover_audit_tail, sync_audit_directory, AuditChain, AuditLogFile, DiskAuditLog, RotationOps,
};
use crate::config::{parse_args, AuditSyncMode, Config, KeyField};
use crate::escalation::{EscalationState, EscalationStore, ResolveOutcome};
use crate::evaluate::{
    evaluation_response, recover_evaluation, timeout_from_matched_rules, validate_json_depth,
    ActionEnvelope,
};
use crate::http::{Request, Response};
use crate::ratelimit::{RateLimiter, TokenBucket};
use crate::velocity::{VelocityTracker, VelocityWindow, VELOCITY_MAX_EVENTS_PER_KEY};
use crate::{method_not_allowed, Proxy};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tg-proxy-test-{tag}-{}-{}",
        std::process::id(),
        crate::evaluate::unique_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn req_post(path: &str, body: &[u8]) -> Request {
    Request {
        method: "POST".to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: body.to_vec(),
        body_too_large: false,
    }
}

fn req_post_auth(path: &str, body: &[u8], token: &str) -> Request {
    Request {
        method: "POST".to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Authorization".to_string(), format!("Bearer {token}")),
        ],
        body: body.to_vec(),
        body_too_large: false,
    }
}

fn req_get(path: &str) -> Request {
    Request {
        method: "GET".to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: Vec::new(),
        body: Vec::new(),
        body_too_large: false,
    }
}

fn parse_resp_json(r: &Response) -> serde_json::Value {
    serde_json::from_slice(&r.body).expect("response is JSON")
}

fn sample_trace(id: &str) -> Trace {
    let mut t = Trace {
        trace_id: id.to_string(),
        timestamp: Timestamp::now_utc(),
        envelope_id: format!("env-{id}"),
        agent_id: "agent-1".to_string(),
        tool_name: "issue_refund".to_string(),
        decision: DECISION_ALLOWED.to_string(),
        action_taken: "allowed".to_string(),
        mode: "enforcement".to_string(),
        ..Trace::default()
    };
    stamp_provenance(&mut t, "0.9.0", &format!("sha256:{}", "a".repeat(64))).unwrap();
    t
}

/// Fault-injectable wrapper around `DiskAuditLog`.
struct FaultyAuditLog {
    inner: DiskAuditLog,
    fail_stat: Arc<AtomicBool>,
    short_write_bytes: Arc<AtomicUsize>,
    fail_write_after_full: Arc<AtomicBool>,
    fail_sync_count: Arc<AtomicUsize>,
    fail_truncate: Arc<AtomicBool>,
    fail_close: Arc<AtomicBool>,
    write_calls: Arc<AtomicUsize>,
}

impl FaultyAuditLog {
    fn new(path: &std::path::Path) -> (Self, FaultControls) {
        let ctrl = FaultControls::default();
        let log = Self {
            inner: DiskAuditLog::open(path).unwrap(),
            fail_stat: Arc::clone(&ctrl.fail_stat),
            short_write_bytes: Arc::clone(&ctrl.short_write_bytes),
            fail_write_after_full: Arc::clone(&ctrl.fail_write_after_full),
            fail_sync_count: Arc::clone(&ctrl.fail_sync_count),
            fail_truncate: Arc::clone(&ctrl.fail_truncate),
            fail_close: Arc::clone(&ctrl.fail_close),
            write_calls: Arc::clone(&ctrl.write_calls),
        };
        (log, ctrl)
    }
}

#[derive(Default, Clone)]
struct FaultControls {
    fail_stat: Arc<AtomicBool>,
    short_write_bytes: Arc<AtomicUsize>,
    fail_write_after_full: Arc<AtomicBool>,
    fail_sync_count: Arc<AtomicUsize>,
    fail_truncate: Arc<AtomicBool>,
    fail_close: Arc<AtomicBool>,
    write_calls: Arc<AtomicUsize>,
}

impl AuditLogFile for FaultyAuditLog {
    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        let sw = self.short_write_bytes.swap(0, Ordering::SeqCst);
        if sw > 0 {
            let take = sw.min(buf.len());
            self.inner.write_bytes(&buf[..take])?;
            return Ok(take);
        }
        if self.fail_write_after_full.swap(false, Ordering::SeqCst) {
            let _ = self.inner.write_bytes(buf)?;
            return Err(io::Error::other("injected write error after full write"));
        }
        self.inner.write_bytes(buf)
    }

    fn sync_all(&mut self) -> io::Result<()> {
        let prev = self.fail_sync_count.load(Ordering::SeqCst);
        if prev > 0 {
            self.fail_sync_count.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other("injected sync error"));
        }
        self.inner.sync_all()
    }

    fn size(&self) -> io::Result<u64> {
        if self.fail_stat.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected stat error"));
        }
        self.inner.size()
    }

    fn truncate(&mut self, size: u64) -> io::Result<()> {
        if self.fail_truncate.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected truncate error"));
        }
        self.inner.truncate(size)
    }

    fn close(&mut self) -> io::Result<()> {
        if self.fail_close.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected close error"));
        }
        self.inner.close()
    }
}

fn make_proxy(dir: &std::path::Path, policy_yaml: &str, mut cfg: Config) -> Proxy {
    let pol_dir = dir.join("policies");
    fs::create_dir_all(&pol_dir).unwrap();
    if !policy_yaml.is_empty() {
        fs::write(pol_dir.join("test.yaml"), policy_yaml).unwrap();
    }
    cfg.policy_dir = pol_dir;
    cfg.audit_log = dir.join("decisions.jsonl");
    Proxy::new(cfg).expect("proxy starts")
}

// ---- Audit integrity & rotation tests ----

#[test]
fn audit_open_startup_checks_intact_tampered_detached_and_rotation() {
    let dir = temp_dir("audit-open");
    let log_path = dir.join("decisions.jsonl");

    // No existing file -> starts cleanly, and holds exclusive lock
    let chain = AuditChain::open(&log_path, AuditSyncMode::Every, 1, 0).unwrap();
    let dup_err = match AuditChain::open(&log_path, AuditSyncMode::Every, 1, 0) {
        Ok(_) => panic!("second writer on same log must be refused"),
        Err(e) => e,
    };
    assert!(dup_err.contains("locked"), "got: {dup_err}");
    let mut t1 = sample_trace("t1");
    let mut t2 = sample_trace("t2");
    let mut t3 = sample_trace("t3");
    chain.append(&mut t1, false).unwrap();
    chain.append(&mut t2, false).unwrap();
    chain.append(&mut t3, false).unwrap();
    drop(chain);

    // Intact chain starts
    assert!(AuditChain::open(&log_path, AuditSyncMode::Every, 1, 0).is_ok());

    // Middle record broken link refuses to start
    let lines: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(lines.len(), 3);
    let broken_mid = dir.join("broken_mid.jsonl");
    let tampered_line1 = lines[0].replace("agent-1", "agent-X");
    fs::write(
        &broken_mid,
        format!("{tampered_line1}\n{}\n{}\n", lines[1], lines[2]),
    )
    .unwrap();
    assert!(AuditChain::open(&broken_mid, AuditSyncMode::Every, 1, 0).is_err());

    // Detached suffix (genesis record with non-empty prev_hash) refuses to start
    let detached = dir.join("detached.jsonl");
    fs::write(&detached, format!("{}\n{}\n", lines[1], lines[2])).unwrap();
    assert!(AuditChain::open(&detached, AuditSyncMode::Every, 1, 0).is_err());

    // Broken link across rotation boundary refuses to start
    let rot_active = dir.join("rot_bad.jsonl");
    let rot_1 = dir.join("rot_bad.jsonl.1");
    fs::write(&rot_1, format!("{}\n", lines[0])).unwrap();
    fs::write(&rot_active, format!("{}\n", lines[2])).unwrap(); // skips lines[1]!
    assert!(AuditChain::open(&rot_active, AuditSyncMode::Every, 1, 0).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_eof_tail_delimiter_and_prerotation_preservation() {
    let dir = temp_dir("audit-eof");
    let log_path = dir.join("decisions.jsonl");

    // Write valid record WITHOUT trailing LF
    let mut t1 = sample_trace("eof1");
    t1.canonical_version = CANONICAL_TRACE_VERSION.to_string();
    t1.trace_hash = trace_hash(&t1).unwrap();
    let raw1 = marshal_record(&t1).unwrap();
    fs::write(&log_path, &raw1).unwrap();

    // Reopen with tiny rotate_bytes so next append pre-rotates while preserving LF separator
    let chain =
        AuditChain::open(&log_path, AuditSyncMode::Every, 1, (raw1.len() as u64) + 10).unwrap();
    let mut t2 = sample_trace("eof2");
    chain.append(&mut t2, false).unwrap();
    drop(chain);

    // Both rotated sibling .1 and active file must verify cleanly as one chain
    assert!(dir.join("decisions.jsonl.1").exists());
    let rep = verify_file(&log_path).unwrap();
    assert!(rep.intact, "verify failed: {:?}", rep);
    assert_eq!(rep.records, 2);

    // Recover tail after rotation when active file is empty
    let empty_rot = dir.join("after_rot.jsonl");
    fs::write(
        dir.join("after_rot.jsonl.1"),
        format!("{}\n", String::from_utf8(raw1).unwrap()),
    )
    .unwrap();
    fs::write(&empty_rot, b"").unwrap();
    let recovered = recover_audit_tail(&empty_rot).unwrap();
    assert!(recovered.is_some());
    assert_eq!(recovered.unwrap().0.trace_id, "eof1");
    assert!(recover_audit_tail(&dir.join("none.jsonl"))
        .unwrap()
        .is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_short_write_rollback_and_stat_recovery() {
    let dir = temp_dir("audit-rollback");
    let log_path = dir.join("decisions.jsonl");
    let chain = AuditChain::open(&log_path, AuditSyncMode::Every, 1, 0).unwrap();
    let (faulty, ctrl) = FaultyAuditLog::new(&log_path);
    chain.set_test_hooks(Some(Box::new(faulty)), None);

    let mut t1 = sample_trace("ok1");
    chain.append(&mut t1, false).unwrap();

    // Inject short write -> must roll back cleanly, not poison, allow retry
    ctrl.short_write_bytes.store(25, Ordering::SeqCst);
    let mut t2 = sample_trace("short2");
    let err = chain.append(&mut t2, false).unwrap_err();
    assert!(!err.poisoned);
    assert!(!chain.is_poisoned());

    // Inject pre-write stat failure -> recoverable, not poisoned
    ctrl.fail_stat.store(true, Ordering::SeqCst);
    let err2 = chain.append(&mut t2, false).unwrap_err();
    assert!(!err2.poisoned);
    ctrl.fail_stat.store(false, Ordering::SeqCst);

    // Retry succeeds and full chain verifies cleanly
    chain.append(&mut t2, false).unwrap();
    let rep = verify_file(&log_path).unwrap();
    assert!(rep.intact, "{rep:?}");
    assert_eq!(rep.records, 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_4mib_record_boundary_and_sync_dir_missing() {
    let dir = temp_dir("audit-4mib");
    let log_path = dir.join("decisions.jsonl");
    let chain = AuditChain::open(&log_path, AuditSyncMode::None, 1, 0).unwrap();
    let mut t = sample_trace("big");
    // Build a record just under MAX_TRACE_RECORD_BYTES (4 MiB)
    t.decision_reason = "x".repeat(MAX_TRACE_RECORD_BYTES - 2048);
    chain.append(&mut t, false).unwrap();
    drop(chain);

    let rep = verify_file(&log_path).unwrap();
    assert!(rep.intact, "{rep:?}");
    assert_eq!(rep.records, 1);
    assert!(AuditChain::open(&log_path, AuditSyncMode::None, 1, 0).is_ok());

    #[cfg(not(windows))]
    {
        assert!(sync_audit_directory(&dir.join("does-not-exist-dir")).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
}

// ---- Panic recovery & HTTP method tests ----

#[test]
fn panic_recovery_and_method_not_allowed() {
    let ok = recover_evaluation(|| {
        Ok(Trace {
            decision: DECISION_ALLOWED.to_string(),
            action_taken: "allowed".to_string(),
            decision_reason: String::new(),
            mode: "enforcement".to_string(),
            policies_matched: 0,
            rules_evaluated: 0,
            rules_triggered: 0,
            rule_results: None,
            applied_rule_results: Vec::new(),
            primary_citation: None,
            applied_primary_citation: None,
            is_near_miss: false,
            suggested_response: String::new(),
            ..Trace::default()
        })
    });
    assert!(ok.is_ok());

    let p1 = recover_evaluation::<_, ()>(|| panic!("boom")).unwrap_err();
    assert!(p1.contains("engine panic: boom"));

    let p2 = recover_evaluation::<_, ()>(|| std::panic::panic_any(42usize)).unwrap_err();
    assert!(p2.contains("engine panic:"));

    let p3 = recover_evaluation::<_, ()>(|| {
        let v: Vec<usize> = Vec::new();
        let _ = v[0];
        unreachable!()
    })
    .unwrap_err();
    assert!(p3.contains("engine panic:"));

    let m = method_not_allowed("POST");
    assert_eq!(m.status, 405);
    assert_eq!(m.extra_headers[0], ("Allow", "POST".to_string()));
    assert_eq!(parse_resp_json(&m)["error"], "POST only");
}

// ---- Rate limiter & velocity unit tests ----

#[test]
fn rate_limiter_burst_refill_isolation_and_empty_key() {
    let b = TokenBucket::new(10.0, 2.0);
    assert!(b.take());
    assert!(b.take());
    assert!(!b.take());
    thread::sleep(Duration::from_millis(120));
    assert!(b.take());

    let rl = RateLimiter::new(0.01, 1.0);
    assert!(rl.allow("agent-a"));
    assert!(!rl.allow("agent-a"));
    assert!(rl.allow("agent-b"));
    assert!(rl.allow("")); // empty key bucketed as "_unknown"
    assert!(!rl.allow(""));
    assert_eq!(rl.buckets.stats(), 3);
}

#[test]
fn velocity_window_aggregate_prune_cap_and_keying() {
    let w = VelocityWindow::new();
    let base = 1_700_000_000i64;
    w.record(base - 25 * 3600, 0, 999.0); // > 24h -> pruned
    w.record(base - 2 * 3600, 0, 200.0); // in 24h only
    w.record(base - 1800, 0, 50.0); // in 1h and 24h
    w.record(base - 60, 0, 75.0); // in 1h and 24h
    let (s1, c1, s24, c24) = w.aggregate(base, 0);
    assert_eq!((s1, c1, s24, c24), (125.0, 2, 325.0, 3));

    // Hard cap of 20,000 events
    let w2 = VelocityWindow::new();
    for i in 0..(VELOCITY_MAX_EVENTS_PER_KEY + 50) {
        w2.record(base + (i as i64 % 10), 0, 1.0);
    }
    let (_, _, _, count) = w2.aggregate(base + 10, 0);
    assert_eq!(count as usize, VELOCITY_MAX_EVENTS_PER_KEY);

    let vt = VelocityTracker::new();
    let _ = vt.window_for("a");
    let _ = vt.window_for("");
    assert_eq!(vt.stats(), 2);

    let facts = Facts {
        agent: "ag".to_string(),
        session: "se".to_string(),
        org: "or".to_string(),
        tool: String::new(),
        group: String::new(),
        envelope: String::new(),
        amount: 0.0,
        amount_ok: true,
    };
    assert_eq!(KeyField::Agent.value(&facts), "ag");
    assert_eq!(KeyField::Session.value(&facts), "se");
    assert_eq!(KeyField::Org.value(&facts), "or");
}

// ---- Escalation store & handler fault-injection tests ----

#[test]
fn escalation_store_reservation_lifecycle_receipt_and_expiry() {
    let clock = Arc::new(Mutex::new(
        Timestamp::from_unix_utc(1_700_000_000, 0).unwrap(),
    ));
    let c2 = Arc::clone(&clock);
    let store = EscalationStore::with_cap_and_clock(4, Box::new(move || *c2.lock().unwrap()));

    let env = ActionEnvelope {
        envelope_id: "e1".to_string(),
        tool_name: "wire".to_string(),
        ..ActionEnvelope::default()
    };
    let dec = Trace {
        decision: DECISION_ESCALATED.to_string(),
        action_taken: ACTION_ESCALATED.to_string(),
        decision_reason: "escalate".to_string(),
        mode: "enforcement".to_string(),
        policies_matched: 1,
        rules_evaluated: 1,
        rules_triggered: 1,
        rule_results: None,
        applied_rule_results: Vec::new(),
        primary_citation: None,
        applied_primary_citation: None,
        is_near_miss: false,
        suggested_response: String::new(),
        ..Trace::default()
    };

    // Hidden while registering; collision rejected; default timeout = 15m when < 1
    let r1 = store.reserve(env.clone(), &dec, 0).unwrap();
    assert!(store.get("e1").is_none());
    assert!(store.list().is_empty());
    assert!(store.reserve(env.clone(), &dec, 5).is_none());
    assert!(store.publish_reserved(&r1));
    let got = store.get("e1").unwrap();
    assert_eq!(got.state, EscalationState::Pending);
    assert_eq!(
        got.expires_at.unix_secs() - got.created_at.unix_secs(),
        15 * 60
    );

    // Discard only exact hidden reservation
    let env2 = ActionEnvelope {
        envelope_id: "e2".to_string(),
        ..env.clone()
    };
    let r2 = store.reserve(env2, &dec, 5).unwrap();
    let stale = crate::escalation::Reservation {
        id: "e2".to_string(),
        token: r2.token + 99,
    };
    assert!(!store.discard_reserved(&stale));
    assert!(store.discard_reserved(&r2));
    assert!(store.get("e2").is_none());

    // The audited transition publishes the receipt and state together.
    let mut tr = sample_trace("rcpt");
    tr.canonical_version = CANONICAL_TRACE_VERSION.to_string();
    tr.trace_hash = trace_hash(&tr).unwrap();
    let rcpt = tg_audit::new_decision_receipt(&tr).unwrap();
    let approved =
        match store.resolve_audited("e1", "approver".into(), "ok".into(), true, |candidate| {
            candidate.resolution_receipt = Some(rcpt.clone());
            Ok(())
        }) {
            ResolveOutcome::Resolved(e) => e,
            _ => panic!("expected resolved"),
        };
    assert_eq!(approved.state, EscalationState::Approved);
    assert_eq!(approved.resolution_receipt.as_ref(), Some(&rcpt));
    assert!(matches!(
        store.resolve_audited("e1", String::new(), String::new(), false, |_| panic!(
            "second resolution"
        )),
        ResolveOutcome::AlreadyResolved(_)
    ));
    assert_eq!(store.get("e1").unwrap().resolution_receipt, Some(rcpt));

    // Advance clock past expiry and reap
    let env3 = ActionEnvelope {
        envelope_id: "e3".to_string(),
        ..env
    };
    let r3 = store.reserve(env3, &dec, 5).unwrap();
    assert!(store.publish_reserved(&r3));
    *clock.lock().unwrap() = Timestamp::from_unix_utc(1_700_000_000 + 6 * 60, 0).unwrap();
    // Past due cannot be approved
    assert!(matches!(
        store.resolve_audited("e3", "bob".into(), "late".into(), true, |_| Ok(())),
        ResolveOutcome::PastDue(_)
    ));
    let (expired, failures) = store.reap_expired_audited(|_| Ok(()));
    assert_eq!(expired.len(), 1);
    assert!(failures.is_empty());
    assert_eq!(store.get("e3").unwrap().state, EscalationState::Expired);
}

#[test]
fn escalation_and_shadow_operational_fault_injection() {
    let pol = r#"schema_version: 1
policy_id: pol-esc
name: Escalate high
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
rules:
  - rule_id: r-esc
    name: High refund
    effect: escalate
    effect_config:
      timeout_minutes: 7
    conditions:
      field: amount
      operator: gt
      value: 500
  - rule_id: r-flag
    name: Medium refund
    effect: flag
    conditions:
      field: amount
      operator: gt
      value: 100
"#;

    let dir = temp_dir("esc-faults");
    let cfg = Config {
        approver_token: "secret-tok".to_string(),
        audit_sync_mode: AuditSyncMode::None,
        velocity_track: true,
        ..Config::default()
    };
    let proxy = make_proxy(&dir, pol, cfg);
    let (faulty, ctrl) = FaultyAuditLog::new(&dir.join("decisions.jsonl"));
    proxy.audit.set_test_hooks(Some(Box::new(faulty)), None);

    // 1. Initial escalation sync failure (1st sync fails, rollback sync succeeds) -> durably records deny, never published!
    ctrl.fail_sync_count.store(1, Ordering::SeqCst);
    let resp = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"esc-sync-fail","tool_name":"issue_refund","parameters":{"amount":900}}"#,
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(parse_resp_json(&resp)["action_taken"], ACTION_DENIED);
    assert!(proxy.escalations.get("esc-sync-fail").is_none());
    assert!(!proxy.audit.is_poisoned());

    // 2. Successful escalation (uses rule timeout_minutes=7) and stores velocity totals (Finding 4)
    let _allow_100 = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"first-100","agent_id":"vel-agent","tool_name":"issue_refund","parameters":{"amount":100}}"#,
    ));
    let resp2 = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"esc-1","agent_id":"vel-agent","tool_name":"issue_refund","parameters":{"amount":900}}"#,
    ));
    assert_eq!(resp2.status, 202);
    let e1 = proxy.escalations.get("esc-1").unwrap();
    assert_eq!(
        e1.expires_at.unix_secs() - e1.created_at.unix_secs(),
        7 * 60
    );
    let got_esc = parse_resp_json(&proxy.dispatch(&req_get("/escalations/esc-1")));
    let av = &got_esc["envelope"]["context"]["verified"]["agent_velocity"];
    assert_eq!(av["monetary_count_1h"], 2);
    assert_eq!(av["monetary_sum_1h"], 1000.0);
    assert_eq!(av["monetary_count_24h"], 2);
    assert_eq!(av["monetary_sum_24h"], 1000.0);

    // 3. Duplicate envelope_id collision downgrades to deny & clears policy attribution
    let dup = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"esc-1","tool_name":"issue_refund","parameters":{"amount":900}}"#,
    ));
    assert_eq!(dup.status, 200);
    let dup_j = parse_resp_json(&dup);
    assert_eq!(dup_j["action_taken"], ACTION_DENIED);
    assert!(dup_j.get("primary_citation").is_none());

    // A stored number that no double can hold stays readable in every answer.
    let big = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"esc-big","tool_name":"issue_refund","parameters":{"amount":900,"note":1e400}}"#,
    ));
    assert_eq!(big.status, 202);
    let deny = || req_post_auth("/escalations/esc-big/deny", b"{}", "secret-tok");
    for (request, status) in [
        (req_get("/escalations"), 200),
        (req_get("/escalations/esc-big"), 200),
        (deny(), 200),
        (deny(), 409),
    ] {
        let answer = proxy.dispatch(&request);
        let body = String::from_utf8_lossy(&answer.body);
        assert!(
            answer.status == status && body.contains(r#""note":1e400"#),
            "{} {body}",
            answer.status
        );
    }

    // 4. Approval sync failure rolls back cleanly and leaves pending (503)
    ctrl.fail_sync_count.store(1, Ordering::SeqCst);
    let bad_app = proxy.dispatch(&req_post_auth(
        "/escalations/esc-1/approve",
        br#"{"approver":"ops","reason":"ok"}"#,
        "secret-tok",
    ));
    assert_eq!(bad_app.status, 503);
    assert_eq!(
        proxy.escalations.get("esc-1").unwrap().state,
        EscalationState::Pending
    );
    assert!(!proxy.audit.is_poisoned());

    // 5. Approval full-write + rollback failure becomes Indeterminate and poisons /readyz!
    ctrl.fail_sync_count.store(1, Ordering::SeqCst);
    ctrl.fail_truncate.store(true, Ordering::SeqCst);
    let indet = proxy.dispatch(&req_post_auth(
        "/escalations/esc-1/approve",
        br#"{"approver":"ops","reason":"ok"}"#,
        "secret-tok",
    ));
    assert_eq!(indet.status, 503);
    assert_eq!(
        proxy.escalations.get("esc-1").unwrap().state,
        EscalationState::Indeterminate
    );
    assert!(proxy.audit.is_poisoned());
    let ready = proxy.dispatch(&req_get("/readyz"));
    assert_eq!(ready.status, 503);

    // 6. Poisoned writer skips retry write on subsequent fail-closed deny
    let writes_before = ctrl.write_calls.load(Ordering::SeqCst);
    let flagged_fail = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"flag-after-poison","tool_name":"issue_refund","parameters":{"amount":200}}"#,
    ));
    assert_eq!(
        parse_resp_json(&flagged_fail)["action_taken"],
        ACTION_DENIED
    );
    assert_eq!(ctrl.write_calls.load(Ordering::SeqCst), writes_before);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shadow_mode_velocity_and_receipt_omission_on_fail_open() {
    let pol = r#"schema_version: 1
policy_id: pol-vel
name: Velocity cap
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [issue_refund]
rules:
  - rule_id: r-vel
    name: 1h sum cap
    effect: deny
    conditions:
      field: context.verified.agent_velocity.monetary_sum_1h
      operator: gt
      value: 500
"#;

    let dir = temp_dir("vel-shadow");
    let cfg = Config {
        velocity_track: true,
        fail_closed: false,
        ..Config::default()
    };
    let proxy = make_proxy(&dir, pol, cfg);

    // Two 300 refunds: first allowed, second crosses 500 -> denied (even with fake old client timestamp!)
    let r1 = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"agent_id":"a1","timestamp":"2020-01-01T00:00:00Z","tool_name":"issue_refund","parameters":{"amount":300}}"#,
    ));
    assert_eq!(parse_resp_json(&r1)["action_taken"], "allowed");

    let r2 = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"agent_id":"a1","timestamp":"2020-01-01T00:00:00Z","tool_name":"issue_refund","parameters":{"amount":300}}"#,
    ));
    assert_eq!(parse_resp_json(&r2)["action_taken"], ACTION_DENIED);

    // Caller-supplied agent_velocity is never overwritten
    let r3 = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"agent_id":"a1","tool_name":"issue_refund","parameters":{"amount":10},"context":{"verified":{"agent_velocity":{"monetary_sum_1h":999,"monetary_count_1h":1,"monetary_sum_24h":999,"monetary_count_24h":1}}}}"#,
    ));
    assert_eq!(parse_resp_json(&r3)["action_taken"], ACTION_DENIED);

    // Shadow mode proceeds without registering escalation, records velocity
    let mut r_sh = req_post(
        "/evaluate",
        br#"{"agent_id":"a2","tool_name":"issue_refund","parameters":{"amount":400}}"#,
    );
    r_sh.query = "mode=shadow".to_string();
    let res_sh = proxy.dispatch(&r_sh);
    assert_eq!(parse_resp_json(&res_sh)["action_taken"], "allowed");
    // Second call for a2 in enforcement sees 400 + 200 = 600 > 500 -> denied!
    let res_a2 = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"agent_id":"a2","tool_name":"issue_refund","parameters":{"amount":200}}"#,
    ));
    assert_eq!(parse_resp_json(&res_a2)["action_taken"], ACTION_DENIED);

    // Fail-open audit failure omits decision_receipt without altering decision
    let (faulty, ctrl) = FaultyAuditLog::new(&dir.join("decisions.jsonl"));
    proxy.audit.set_test_hooks(Some(Box::new(faulty)), None);
    ctrl.fail_stat.store(true, Ordering::SeqCst);
    let r_open = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"agent_id":"a3","tool_name":"issue_refund","parameters":{"amount":50}}"#,
    ));
    let j_open = parse_resp_json(&r_open);
    assert_eq!(j_open["action_taken"], "allowed");
    assert!(j_open.get("decision_receipt").is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rotation_failure_poisons_and_policy_reload_rejects_duplicates() {
    let dir = temp_dir("rot-dup");
    let pol_ok = "schema_version: 1\npolicy_id: p1\nname: P1\nversion: 1\nstatus: approved\nmode: enforcement\nscope:\n  tool_names: [t1]\nrules:\n  - rule_id: r1\n    name: R1\n    effect: deny\n    conditions:\n      field: tool_name\n      operator: eq\n      value: t1\n";
    let cfg = Config {
        audit_rotate_bytes: 200,
        ..Config::default()
    };
    let proxy = make_proxy(&dir, pol_ok, cfg);

    // Append one record so active file is non-empty
    let _ = proxy.dispatch(&req_post("/evaluate", br#"{"tool_name":"other"}"#));

    // Inject rename failure -> pre-rotation fails and poisons writer
    proxy.audit.set_test_hooks(
        None,
        Some(RotationOps {
            rename: Box::new(|_, _| Err(io::Error::other("injected rename fail"))),
            sync_dir: Box::new(|_| Ok(())),
        }),
    );
    let _ = proxy.dispatch(&req_post("/evaluate", br#"{"tool_name":"other"}"#));
    assert!(proxy.audit.is_poisoned());

    // Duplicate policy identity / rule ID rejected on reload, old snapshot stays active
    fs::write(dir.join("policies").join("dup.yaml"), pol_ok).unwrap();
    assert!(proxy.reload().is_err());
    assert_eq!(proxy.snapshot.load().policies.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_refusals_amount_provenance_depth_and_shadow_timeout() {
    // Removed -tools-yaml refused
    let err = parse_args(&["-tools-yaml".into(), "tools.yaml".into()]).unwrap_err();
    assert!(err.contains("policy files"));

    // Protection flags now parse cleanly and wire tg-policy system_policies
    for flag in [
        vec!["-protect-paths".into(), "/etc".into()],
        vec!["-protect-path".into(), "/etc".into()],
        vec!["-protect-self".into()],
        vec!["-unknown-tools-deny".into()],
    ] {
        assert!(parse_args(&flag).is_ok(), "flag should parse: {flag:?}");
    }

    // Engine single-reader Facts: odd Go numbers, folded keys, repeated objects, invalid amount
    let bytes = tg_policy::compile(&[], &[], &tg_policy::Settings::default(), false).unwrap();
    let eng = tg_engine::Engine::open(bytes).unwrap();
    let (f_hex, _) = eng
        .with_read(
            "envelope",
            br#"{"Tool_Name":"pay","Agent_ID":"a1","Parameters":{"amount":"0x1p10"}}"#,
            |facts, call| (facts, call.decide(tg_engine::Mode::Enforcement)),
        )
        .unwrap();
    assert_eq!(f_hex.tool, "pay");
    assert_eq!(f_hex.agent, "a1");
    assert_eq!(f_hex.amount, 1024.0);
    assert!(f_hex.amount_ok);

    let (f_bad, _) = eng
        .with_read(
            "envelope",
            br#"{"tool_name":"pay","parameters":{"amount":-5}}"#,
            |facts, call| (facts, call.decide(tg_engine::Mode::Enforcement)),
        )
        .unwrap();
    assert_eq!(f_bad.amount, 1e18);
    assert!(!f_bad.amount_ok);

    let (f_huge, _) = eng
        .with_read(
            "envelope",
            br#"{"tool_name":"pay","parameters":{"amount":1e400}}"#,
            |facts, call| (facts, call.decide(tg_engine::Mode::Enforcement)),
        )
        .unwrap();
    assert_eq!(f_huge.amount, 1e18);
    assert!(!f_huge.amount_ok);

    // Depth check
    assert!(validate_json_depth(b"[[[1]]]", 3).is_ok());
    assert!(validate_json_depth(b"[[[[1]]]]", 3).is_err());

    // Shadow rule timeout must not control enforced escalation
    let shadow_pol = tg_policy::parse_policy_str(
        "schema_version: 1\npolicy_id: ps\nname: PS\nversion: 1\nstatus: approved\nmode: shadow\nscope:\n  tool_names: [x]\nrules:\n  - rule_id: rs\n    name: RS\n    effect: escalate\n    effect_config:\n      timeout_minutes: 99\n    conditions:\n      field: tool_name\n      operator: eq\n      value: x\n",
        "ps.yaml",
    )
    .unwrap();
    assert_eq!(shadow_pol.mode, PolicyMode::Shadow);
    let res = Trace {
        decision: DECISION_ESCALATED.to_string(),
        action_taken: ACTION_ALLOWED_SHADOW.to_string(),
        decision_reason: String::new(),
        mode: "shadow".to_string(),
        policies_matched: 1,
        rules_evaluated: 1,
        rules_triggered: 1,
        rule_results: Some(vec![tg_audit::RuleResult {
            rule_id: "rs".to_string(),
            rule_name: "RS".to_string(),
            policy_id: "ps".to_string(),
            policy_version: 1,
            matched: true,
            effect: "escalate".to_string(),
            severity: String::new(),
            citation: Default::default(),
            details: String::new(),
        }]),
        applied_rule_results: Vec::new(),
        primary_citation: None,
        applied_primary_citation: None,
        is_near_miss: false,
        suggested_response: String::new(),
        ..Trace::default()
    };
    assert_eq!(timeout_from_matched_rules(&res, &[shadow_pol]), 0);
    let _ = (DECISION_FLAGGED, ACTION_FLAGGED, Instant::now());
}

// ---- Protected paths & unknown-tools counterparts (Point 4) ----

#[test]
fn protect_paths_write_read_shell_and_audit_chain() {
    let pol = r#"schema_version: 1
policy_id: pol-protect-test
name: protect-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [read]
  tool_groups: [filesystem]
rules:
  - rule_id: flag-reads
    name: Flag reads
    conditions:
      field: tool_name
      operator: eq
      value: read
    effect: flag
    citation: {document_id: d, excerpt: "flag reads"}
"#;
    let dir = temp_dir("protect-paths");
    let protected = dir.join("secret_dir");
    fs::create_dir_all(&protected).unwrap();
    let cfg = Config {
        protect_paths: vec![protected.to_string_lossy().into_owned()],
        ..Config::default()
    };
    let proxy = make_proxy(&dir, pol, cfg);
    let target = protected.join("evil.yaml").to_string_lossy().into_owned();

    // TestProtect_WriteToProtectedPath_Returns403
    let w_body = serde_json::json!({
        "envelope_id": "env-protect-write-1",
        "agent_id": "a1",
        "tool_name": "write",
        "tool_group": "filesystem",
        "parameters": {"file_path": target}
    })
    .to_string();
    let w_resp = proxy.dispatch(&req_post("/evaluate", w_body.as_bytes()));
    assert_eq!(w_resp.status, 403);
    let w_json = parse_resp_json(&w_resp);
    assert_eq!(w_json["decision"], "denied");
    assert_eq!(w_json["action_taken"], ACTION_DENIED);
    assert!(w_json.get("decision_receipt").is_some());

    // TestProtect_ReadOfProtectedPath_Returns200 (system policy stripped from rule_results)
    let r_body = serde_json::json!({
        "envelope_id": "env-protect-read-1",
        "agent_id": "a1",
        "tool_name": "read",
        "tool_group": "filesystem",
        "parameters": {"file_path": target}
    })
    .to_string();
    let r_resp = proxy.dispatch(&req_post("/evaluate", r_body.as_bytes()));
    assert_eq!(r_resp.status, 200);
    let r_json = parse_resp_json(&r_resp);
    assert_eq!(r_json["decision"], "flagged");
    assert_eq!(r_json["policies_matched"], 1);
    assert_eq!(r_json["rules_evaluated"], 1);
    assert_eq!(r_json["rule_results"].as_array().unwrap().len(), 1);
    assert_eq!(r_json["rule_results"][0]["policy_id"], "pol-protect-test");

    // TestProtect_ShellCommandToProtectedPath_Returns403
    let sh_body = serde_json::json!({
        "envelope_id": "env-protect-shell-1",
        "agent_id": "a1",
        "tool_name": "bash",
        "tool_group": "shell",
        "parameters": {"command": format!("echo hack > {}", target.replace('\\', "/"))}
    })
    .to_string();
    let sh_resp = proxy.dispatch(&req_post("/evaluate", sh_body.as_bytes()));
    assert_eq!(sh_resp.status, 403);
    assert_eq!(parse_resp_json(&sh_resp)["decision"], "denied");

    // TestProtect_AuditChainIntactAfterMultipleDenies
    let rep = verify_file(&dir.join("decisions.jsonl")).unwrap();
    assert!(rep.intact, "{rep:?}");
    assert_eq!(rep.records, 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unknown_tool_operational_deny_clears_shadow_policy_attribution() {
    let pol = r#"schema_version: 1
policy_id: pol-shadow-grp
name: Shadow group
version: 1
status: approved
mode: shadow
scope:
  tool_groups: [db]
rules:
  - rule_id: r-sh
    name: Shadow rule
    conditions:
      field: tool_group
      operator: eq
      value: db
    effect: deny
    citation: {document_id: d-sh, excerpt: "shadow excerpt"}
"#;
    let dir = temp_dir("unknown-tool");
    let cfg = Config {
        unknown_tools_deny: true,
        ..Config::default()
    };
    let proxy = make_proxy(&dir, pol, cfg);
    let resp = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"tool_name":"drop_table_v2","tool_group":"db"}"#,
    ));
    assert_eq!(resp.status, 200);
    let j = parse_resp_json(&resp);
    assert_eq!(j["decision"], "denied");
    assert_eq!(j["action_taken"], ACTION_DENIED);
    assert_eq!(j["effective_mode"], "shadow");
    assert!(j["decision_reason"]
        .as_str()
        .unwrap()
        .contains("unknown-tools-deny"));
    assert!(j.get("primary_citation").is_none());
    assert!(j.get("applied_primary_citation").is_none());
    assert!(j.get("applied_rule_results").is_none());
    // User shadow rule stays in rule_results, system policy stripped!
    assert_eq!(j["policies_matched"], 1);
    assert_eq!(j["rules_evaluated"], 1);
    assert_eq!(j["rule_results"][0]["policy_id"], "pol-shadow-grp");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_framing_slow_header_idle_shutdown_and_percent_encoding() {
    use crate::http::{
        percent_decode_path, percent_encode_path_segment, serve_with_limits, ServerControl,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    assert_eq!(percent_encode_path_segment("case 7"), "case%207");
    assert_eq!(percent_decode_path("case%207"), "case 7");
    assert_eq!(percent_encode_path_segment("caf\u{00e9}"), "caf%C3%A9");
    assert_eq!(percent_decode_path("caf%C3%A9"), "caf\u{00e9}");
    assert_eq!(percent_decode_path("A+B"), "A+B");
    assert_eq!(percent_decode_path("A%2BB"), "A+B");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let ctrl = ServerControl::new();
    let ctrl_srv = Arc::clone(&ctrl);
    let handler = Arc::new(|req: &Request| match req.path.as_str() {
        "/evaluate" | "/healthz" => Response::text(200, "ok"),
        _ => Response::http_error(404, "not found"),
    });
    let srv_thread = thread::spawn(move || {
        let _ = serve_with_limits(listener, ctrl_srv, handler, 4, Duration::from_millis(150));
    });

    let send = |raw: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut response = String::new();
        // Read until EOF: a rejection must also close the connection.
        s.read_to_string(&mut response).unwrap();
        response
    };
    let reject = |raw: &str| {
        let response = send(raw);
        assert!(
            response.starts_with("HTTP/1.1 400"),
            "{raw:?}: {response:?}"
        );
        assert!(
            response.contains("\r\nConnection: close\r\n"),
            "{response:?}"
        );
    };
    for headers in [
        "Content-Length: 2\r\nContent-Length: 3",
        "Content-Length: 2\r\nTransfer-Encoding: chunked",
        "Content-Length: +2",
        "Content-Length: -1",
        "Content-Length: 2, 2",
        "Content-Length: 0x2",
        "Content-Length: 2 0",
        "Content-Length:",
        "Host: y\r\nContent-Length: 2",
    ] {
        reject(&format!(
            "POST /evaluate HTTP/1.1\r\nHost: x\r\n{headers}\r\n\r\n{{}}"
        ));
    }
    reject("POST /evaluate HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}");
    reject("POST /evaluate HTTP/1.1\nHost: x\nContent-Length: 2\n\n{}");
    for (version, coding) in [
        ("1.1", "chunked, identity"),
        ("1.1", "gzip, chunked"),
        ("1.1", "chunked\r\nTransfer-Encoding: chunked"),
        ("1.1", "xchunked"),
        ("1.0", "chunked"),
    ] {
        reject(&format!("POST /evaluate HTTP/{version}\r\nHost: x\r\nTransfer-Encoding: {coding}\r\n\r\n0\r\n\r\n"));
    }
    let head = "POST /evaluate HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
    for size in [
        "+2",
        " 2",
        "2 ",
        "2 ;a=b",
        "00000000000000002",
        "0x2",
        ";a=b",
        "z",
    ] {
        reject(&format!("{head}{size}\r\n{{}}\r\n0\r\n\r\n"));
    }
    reject(&format!("{head}2;a=b\n{{}}\r\n0\r\n\r\n"));
    reject(&format!("{head}2\n{{}}\n0\n\n"));
    reject(&format!("{head}2\r\n{{}}\r\n0\r\nX: a\n\n"));
    let trailer = |lines| {
        let head = head.replace("Host: x", "Host: x\r\nConnection: close");
        format!("{head}2\r\n{{}}\r\n0\r\n{}\r\n", "X: a\r\n".repeat(lines))
    };
    assert!(send(&trailer(256)).starts_with("HTTP/1.1 200"));
    reject(&trailer(257));
    reject("\r\nGET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
    // One empty line after a body is allowed, a second one is not.
    for (blank, second) in [("\r\n", "200"), ("\r\n\r\n", "400"), ("\n", "400")] {
        let response = send(&format!("POST /evaluate HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{{}}{blank}GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
        let status: Vec<_> = response
            .split("HTTP/1.1 ")
            .skip(1)
            .map(|r| &r[..3])
            .collect();
        assert_eq!(status, ["200", second], "{blank:?}: {response:?}");
    }

    // Truncated chunked trailer (EOF before terminating CRLF) must not answer 200.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(format!("{head}2\r\n{{}}\r\n0\r\n").as_bytes())
            .unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.is_empty(),
            "truncated chunked trailer must close without 200: {resp:?}"
        );
    }

    // Unsupported Expect gets 417; 256 headers ok; 257 headers and >64 KiB header get 431.
    assert!(send(
        "POST /evaluate HTTP/1.1\r\nHost: x\r\nExpect: something\r\nContent-Length: 2\r\n\r\n{}"
    )
    .starts_with("HTTP/1.1 417"));
    let h254: String = (0..254).map(|i| format!("X{i}: 1\r\n")).collect();
    assert!(send(&format!(
        "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{h254}\r\n"
    ))
    .starts_with("HTTP/1.1 200"));
    assert!(send(&format!(
        "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{h254}X255: 1\r\n\r\n"
    ))
    .starts_with("HTTP/1.1 431"));
    let big_hdr = format!(
        "GET /healthz HTTP/1.1\r\nHost: x\r\nX: {}\r\n\r\n",
        "a".repeat(70 * 1024)
    );
    assert!(send(&big_hdr).starts_with("HTTP/1.1 431"));

    for (target, status) in [("http://host/evaluate", 200), ("/%65valuate", 404)] {
        let response = send(&format!("POST {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding:\t ChUnKeD \t\r\n\r\n0000000000000002;a=b\r\n{{}}\r\n0\r\n\r\n"));
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response:?}"
        );
    }

    // 2. Silent fresh connection and slowloris partial header cut off after header_timeout (150ms)
    for initial in [&b""[..], &b"GET /healthz HTTP/1.1\r\nHost: "[..]] {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        if !initial.is_empty() {
            s.write_all(initial).unwrap();
        }
        let t0 = Instant::now();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "slow/silent header client must be disconnected");
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    // 3. Idle keep-alive connection closes immediately on shutdown
    let mut idle = TcpStream::connect(addr).unwrap();
    idle.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut b = [0u8; 256];
    let n = idle.read(&mut b).unwrap();
    assert!(std::str::from_utf8(&b[..n])
        .unwrap()
        .starts_with("HTTP/1.1 200"));

    let t_sd = Instant::now();
    ctrl.trigger_shutdown();
    srv_thread.join().unwrap();
    assert!(
        t_sd.elapsed() < Duration::from_millis(500),
        "idle keep-alive shutdown took {:?}",
        t_sd.elapsed()
    );
}

#[test]
fn metadata_keeps_repeated_fields_and_skips_large_numbers() {
    let raw = br#"{"AGENT_\u0056ER\u017fION":"a\nb","unknown":{"no":1e400},
        "turn_number":17,"turn_number":0.5,"timestamp":null,
        "context":{"verified":{"agent_velocity":{}}},
        "CONTEXT":{"Verified":{"other":true}}}"#;
    let meta = crate::evaluate::scan_envelope_meta(raw).unwrap();
    assert_eq!(meta.agent_version, "a\nb");
    assert_eq!(meta.turn_number, 17);
    assert!(meta.has_caller_velocity);
    let raw = br#"{"context":{"verified":{"agent_velocity":{},"agent_velocity":null}}}"#;
    assert!(
        !crate::evaluate::scan_envelope_meta(raw)
            .unwrap()
            .has_caller_velocity
    );
    let raw = b"{\"agent_version\":\"\xff\\t\",\"turn_number\":1e400}";
    assert_eq!(
        crate::evaluate::scan_envelope_meta(raw)
            .unwrap()
            .agent_version,
        "\u{fffd}\t"
    );
}

#[test]
fn stored_envelope_keeps_surrogates_large_numbers_and_merged_context() {
    let trace = Trace {
        envelope_id: "e-raw".into(),
        tool_name: "issue_refund".into(),
        ..Trace::default()
    };
    let raw = br#"{"parameters":{"amount":900,"note":"\ud800","extra":1e400},"Context":{"Verified":{"customer_tier":"vip"}},"context":{"verified":{"order_total":900}}}"#;
    let env = crate::evaluate::build_stored_envelope(raw, &trace, Timestamp::ZERO, None);
    let p = env.parameters.as_ref().expect("parameters preserved").get();
    assert!(p.contains(r"\ud800") && p.contains("1e400"), "got {p}");
    let context = serde_json::to_string(&env.context).unwrap();
    assert!(
        context.contains(r#""verified":{"customer_tier":"vip","order_total":900}"#),
        "got {context}"
    );
}

#[test]
fn stored_envelope_merges_repeated_records_in_linear_time() {
    let stored = |context: &str| {
        let raw = format!(r#"{{"context":{{"verified":{context}}}}}"#);
        let env = crate::evaluate::build_stored_envelope(
            raw.as_bytes(),
            &Trace::default(),
            Timestamp::ZERO,
            None,
        );
        serde_json::to_string(&env.context.verified).unwrap()
    };
    assert_eq!(
        stored(
            r#"{"Justification":{"a":1,"b":2},"justification":{"B":1e400,"a":null},"customer_tier":"vip","customer_tier":null}"#
        ),
        r#"{"customer_tier":"vip","justification":{"a":1,"b":1e400}}"#
    );
    assert_eq!(
        stored(r#"{"agent_budget":{"a":1},"agent_budget":null}"#),
        "{}"
    );
    assert_eq!(
        stored(r#"{"content_categories":["pii"],"content_categories":null}"#),
        "{}"
    );
    assert_eq!(
        stored(r#"{"agent_budget":7,"agent_budget":{"a":1}}"#),
        r#"{"agent_budget":{"a":1}}"#
    );

    let members: Vec<_> = (0..30_000).map(|n| format!(r#""m{n}":{n}"#)).collect();
    let context = format!(
        r#"{{"justification":{{{}}}{}}}"#,
        members.join(","),
        r#","justification":{"x":1}"#.repeat(2_000)
    );
    let start = Instant::now();
    assert!(stored(&context).len() > 300_000);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn evaluation_wire_fields_depend_on_status() {
    let trace = Trace {
        trace_id: "internal".into(),
        decision: "escalated".into(),
        action_taken: "escalated".into(),
        mode: "enforcement".into(),
        envelope_id: "id/a".into(),
        ..Trace::default()
    };
    assert_eq!(evaluation_response(&trace, 202, None).body,
        br#"{"decision":"escalated","action_taken":"escalated","decision_reason":"","effective_mode":"enforcement","policies_matched":0,"rules_evaluated":0,"rules_triggered":0,"rule_results":null,"applied_rule_results":null,"primary_citation":null,"applied_primary_citation":null,"is_near_miss":false,"suggested_response":"","envelope_id":"id/a","escalation_id":"id/a","poll_url":"/escalations/id%2Fa"}
"#);
    let trace = Trace {
        decision: "denied".into(),
        action_taken: "denied".into(),
        decision_reason: "limit".into(),
        ..trace
    };
    assert_eq!(evaluation_response(&trace, 429, None).body,
        br#"{"decision":"denied","action_taken":"denied","decision_reason":"limit","effective_mode":"enforcement"}
"#);
    assert_eq!(evaluation_response(&trace, 200, None).body,
        br#"{"decision":"denied","action_taken":"denied","decision_reason":"limit","effective_mode":"enforcement","policies_matched":0,"rules_evaluated":0,"rules_triggered":0,"rule_results":null,"is_near_miss":false}
"#);
}

#[test]
fn an_address_without_host_takes_ipv4_and_ipv6() {
    use std::net::{TcpListener, TcpStream};
    let listener = crate::config::listen(":0").unwrap();
    let port = listener.local_addr().unwrap().port();
    TcpStream::connect(("127.0.0.1", port)).unwrap();
    if !cfg!(windows) && TcpListener::bind("[::1]:0").is_ok() {
        TcpStream::connect(("::1", port)).unwrap();
    }
    let taken = format!(":{port}");
    assert!(crate::config::listen(&taken).is_err());
}

#[test]
fn proxy_shell_home_fails_closed_and_records_duration() {
    let pol = r#"schema_version: 2
policy_id: pol-shell-home
name: Protect agent private dir
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [bash]
rules:
  - rule_id: r-private
    name: Block writes to agent private dir
    effect: deny
    conditions:
      field: call.writes
      operator: inside
      value: [/home/agent/private/**]
"#;
    // 1. Policy-only protection of /home/agent/private/** (no -protect-path) -> 200 denied + positive duration.
    let dir_pol = temp_dir("shell-home-pol");
    let proxy_pol = make_proxy(
        &dir_pol,
        pol,
        Config {
            audit_sync_mode: AuditSyncMode::None,
            ..Config::default()
        },
    );
    for (idx, cmd) in [
        "echo x > ~/private/k",
        "echo x > $HOME/private/k",
        "rm -rf ~/private",
        "cd && rm -rf private",
    ]
    .into_iter()
    .enumerate()
    {
        let body = format!(
            r#"{{"envelope_id":"sh-pol-{idx}","tool_name":"bash","cwd":"/work","parameters":{{"command":{cmd:?}}}}}"#
        );
        let resp = proxy_pol.dispatch(&req_post("/evaluate", body.as_bytes()));
        assert_eq!(resp.status, 200, "cmd={cmd}");
        let j = parse_resp_json(&resp);
        assert_eq!(
            j["decision"], "denied",
            "proxy must fail closed on agent home expansion for {cmd}: {j}"
        );
    }

    // Benign write outside /home/agent/private/** must still be allowed.
    let benign = proxy_pol.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"sh-pol-benign","tool_name":"bash","cwd":"/work","parameters":{"command":"echo x > /tmp/ok.txt"}}"#,
    ));
    assert_eq!(benign.status, 200);
    assert_eq!(parse_resp_json(&benign)["decision"], "allowed");

    // Verify evaluation_duration_ms is populated in the audit log.
    let audit_text = fs::read_to_string(dir_pol.join("decisions.jsonl")).unwrap();
    let last_line = audit_text.lines().last().unwrap();
    let trace: serde_json::Value = serde_json::from_str(last_line).unwrap();
    let dur = trace["evaluation_duration_ms"].as_f64().unwrap();
    assert!(
        dur > 0.0,
        "expected positive evaluation_duration_ms, got {dur}"
    );

    // 2. System -protect-path /home/agent/.ssh -> 403 denied for agent home commands too.
    let dir = temp_dir("shell-home-sys");
    let cfg = Config {
        protect_paths: vec!["/home/agent/.ssh".to_string()],
        audit_sync_mode: AuditSyncMode::None,
        ..Config::default()
    };
    let proxy = make_proxy(&dir, pol, cfg);
    let resp = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"sh-sys-0","tool_name":"bash","cwd":"/work","parameters":{"command":"echo x > ~/.ssh/authorized_keys"}}"#,
    ));
    assert_eq!(resp.status, 403);
    assert_eq!(parse_resp_json(&resp)["decision"], "denied");
}

#[test]
fn concurrent_velocity_accounting_is_atomic() {
    let pol = r#"schema_version: 1
policy_id: pol-vel-race
name: Cap 1h spend at 100
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [pay]
rules:
  - rule_id: r-vel-cap
    name: Hourly cap
    effect: deny
    conditions:
      field: context.verified.agent_velocity.monetary_sum_1h
      operator: gt
      value: 100
"#;
    let dir = temp_dir("vel-race");
    let cfg = Config {
        audit_sync_mode: AuditSyncMode::None,
        velocity_track: true,
        ..Config::default()
    };
    let proxy = Arc::new(make_proxy(&dir, pol, cfg));
    let threads = 8;
    let barrier = Arc::new(std::sync::Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for i in 0..threads {
        let p = Arc::clone(&proxy);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let body = format!(
                r#"{{"envelope_id":"vr-{i}","agent_id":"same-agent","tool_name":"pay","parameters":{{"amount":60}}}}"#
            );
            b.wait();
            let resp = p.dispatch(&req_post("/evaluate", body.as_bytes()));
            assert_eq!(resp.status, 200);
            parse_resp_json(&resp)["decision"]
                .as_str()
                .unwrap()
                .to_string()
        }));
    }
    let decisions: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let allowed = decisions.iter().filter(|d| d.as_str() == "allowed").count();
    let denied = decisions.iter().filter(|d| d.as_str() == "denied").count();
    assert_eq!(allowed, 1, "expected exactly 1 allowed, got {decisions:?}");
    assert_eq!(
        denied,
        threads - 1,
        "expected {} denied, got {decisions:?}",
        threads - 1
    );

    // Two huge amounts overflowing f64 must saturate (never wrap to 0) and trigger the cap.
    let dir_ovf = temp_dir("vel-overflow");
    let proxy_ovf = make_proxy(
        &dir_ovf,
        pol,
        Config {
            audit_sync_mode: AuditSyncMode::None,
            velocity_track: true,
            ..Config::default()
        },
    );
    let r1 = proxy_ovf.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"ovf-1","agent_id":"ovf-agent","tool_name":"other_tool","parameters":{"amount":1e308}}"#,
    ));
    assert_eq!(r1.status, 200);
    assert_eq!(parse_resp_json(&r1)["decision"], "allowed");
    let r2 = proxy_ovf.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"ovf-2","agent_id":"ovf-agent","tool_name":"other_tool","parameters":{"amount":1e308}}"#,
    ));
    assert_eq!(r2.status, 200);
    assert_eq!(parse_resp_json(&r2)["decision"], "allowed");
    let r3 = proxy_ovf.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"ovf-3","agent_id":"ovf-agent","tool_name":"pay","parameters":{"amount":10}}"#,
    ));
    assert_eq!(r3.status, 200);
    assert_eq!(
        parse_resp_json(&r3)["decision"],
        "denied",
        "overflowed velocity sum must stay above cap, not reset to 0"
    );
}

#[test]
fn velocity_wait_expires_with_audited_denial() {
    let dir = temp_dir("vel-queue");
    let cfg = Config {
        audit_sync_mode: AuditSyncMode::None,
        velocity_track: true,
        fail_closed: false,
        ..Config::default()
    };
    let proxy = Arc::new(make_proxy(&dir, "", cfg));
    // Simulate a slow evaluation on the shared key for calls without an agent ID.
    let hold = proxy.velocity.as_ref().unwrap().acquire_eval("").unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let p = Arc::clone(&proxy);
    let worker = thread::spawn(move || {
        let response = p.dispatch(&req_post(
            "/evaluate",
            br#"{"envelope_id":"waiting","tool_name":"read_file"}"#,
        ));
        send.send(response).unwrap();
    });
    let result = receive.recv_timeout(Duration::from_secs(5));
    drop(hold);
    worker.join().unwrap();
    let response = result.expect("request should time out before the holder finishes");
    assert_eq!(response.status, 429);
    let body = parse_resp_json(&response);
    assert_eq!(body["decision"], "denied");
    assert_eq!(body["decision_reason"], "velocity queue wait timed out");
    let log = fs::read_to_string(dir.join("decisions.jsonl")).unwrap();
    let trace: serde_json::Value = serde_json::from_str(&log).unwrap();
    assert_eq!(trace["envelope_id"], "waiting");
    assert_eq!(trace["decision"], "denied");
    assert_eq!(trace["decision_reason"], body["decision_reason"]);
    let retry = proxy.dispatch(&req_post(
        "/evaluate",
        br#"{"envelope_id":"retry","tool_name":"read_file"}"#,
    ));
    assert_eq!(retry.status, 200);
}

#[test]
fn velocity_eval_guard_isolates_keys_and_releases_on_panic() {
    let vt = crate::velocity::VelocityTracker::new();
    // Holding agent-a's guard must not block agent-b.
    let guard_a = vt.acquire_eval("agent-a").unwrap();
    let guard_b = vt.acquire_eval("agent-b").unwrap();
    drop(guard_b);
    drop(guard_a);

    // A panic while holding the guard must release it so the next waiter proceeds.
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _g = vt.acquire_eval("agent-a").unwrap();
        panic!("simulated evaluation panic");
    }));
    assert!(panicked.is_err());

    let _recovered = vt.acquire_eval("agent-a").unwrap();
}

#[test]
fn startup_policy_failure_creates_no_audit_log() {
    let dir = temp_dir("bad-policy-no-audit");
    let pol_dir = dir.join("policies");
    fs::create_dir_all(&pol_dir).unwrap();
    fs::write(pol_dir.join("broken.yaml"), "not: [valid: yaml").unwrap();
    let audit_log = dir.join("decisions.jsonl");
    let cfg = Config {
        policy_dir: pol_dir,
        audit_log: audit_log.clone(),
        audit_sync_mode: AuditSyncMode::None,
        ..Config::default()
    };
    assert!(Proxy::new(cfg).is_err());
    assert!(
        !audit_log.exists(),
        "audit log must not be created when policy loading fails"
    );
}

#[cfg(unix)]
#[test]
fn concurrent_plugin_calls_do_not_leak_sockets() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    let sha_hex = |data: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    };

    let dir = temp_dir("plugin-cloexec");
    let slow = dir.join("slow.sh");
    let fast = dir.join("fast.sh");
    let fast_started = dir.join("fast_started");
    let slow_started = dir.join("slow_started");
    let sh_quote = |p: &std::path::Path| -> String {
        format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
    };
    let fast_q = sh_quote(&fast_started);
    let slow_q = sh_quote(&slow_started);
    // Deterministic overlap + FD-leak check:
    // 1. fast.sh signals fast_started, then waits for slow_started before replying and exiting.
    // 2. Test thread starts slow_tool ONLY AFTER fast_started exists, guaranteeing slow forks
    //    while fast's parent socketpair FD is open in the parent.
    // 3. slow.sh signals slow_started, checks /proc/$$/fd (on Linux) for any inherited socket
    //    FD >= 3 (which would fail closed to "denied"), sleeps 0.5s, and replies match:false.
    // 4. fast.sh exits immediately on slow_started and must complete in < 350ms as "allowed".
    let fast_src = format!(
        "#!/bin/sh\nread -r _\n: > {fast_q}\ni=0\nwhile [ ! -f {slow_q} ] && [ $i -lt 200 ]; do sleep 0.01; i=$((i+1)); done\nprintf '{{\"match\":false,\"detail\":\"fast-clean\"}}\\n'\n",
    );
    let slow_src = format!(
        "#!/bin/sh\nread -r _\n: > {slow_q}\nif [ -d /proc/$$/fd ]; then\n  for f in /proc/$$/fd/*; do\n    n=${{f##*/}}\n    [ \"$n\" -ge 3 ] 2>/dev/null || continue\n    case \"$(readlink \"$f\" 2>/dev/null)\" in\n      socket:*) printf '{{\"match\":true,\"detail\":\"leaked-socket-fd\"}}\\n'; exit 0 ;;\n    esac\n  done\nfi\nsleep 0.5\nprintf '{{\"match\":false,\"detail\":\"slow-clean\"}}\\n'\n",
    );
    fs::write(&slow, slow_src.as_bytes()).unwrap();
    fs::write(&fast, fast_src.as_bytes()).unwrap();
    fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&fast, fs::Permissions::from_mode(0o755)).unwrap();

    let pol = r#"schema_version: 2
policy_id: pol-plug-conc
name: Concurrent plugin test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [slow_tool, fast_tool]
rules:
  - rule_id: r-slow
    name: Slow plugin
    effect: deny
    conditions:
      and:
        - field: tool_name
          operator: eq
          value: slow_tool
        - plugin:
            name: slow-plug
            fields: [parameters.msg]
  - rule_id: r-fast
    name: Fast plugin
    effect: deny
    conditions:
      and:
        - field: tool_name
          operator: eq
          value: fast_tool
        - plugin:
            name: fast-plug
            fields: [parameters.msg]
"#;
    let cfg = Config {
        audit_sync_mode: AuditSyncMode::None,
        plugins: vec![
            tg_policy::PluginConfig {
                name: "slow-plug".into(),
                path: slow.to_string_lossy().into_owned(),
                sha256: sha_hex(slow_src.as_bytes()),
                env: vec![],
                time_ms: 2500,
                max_output: 0,
            },
            tg_policy::PluginConfig {
                name: "fast-plug".into(),
                path: fast.to_string_lossy().into_owned(),
                sha256: sha_hex(fast_src.as_bytes()),
                env: vec![],
                time_ms: 350,
                max_output: 0,
            },
        ],
        ..Config::default()
    };
    let proxy = Arc::new(make_proxy(&dir, pol, cfg));

    for round in 0..3 {
        let _ = fs::remove_file(&fast_started);
        let _ = fs::remove_file(&slow_started);
        let p_fast = Arc::clone(&proxy);
        let h_fast = std::thread::spawn(move || {
            let body = format!(
                r#"{{"envelope_id":"fast-{round}","tool_name":"fast_tool","parameters":{{"msg":"hi"}}}}"#
            );
            let t0 = Instant::now();
            let resp = p_fast.dispatch(&req_post("/evaluate", body.as_bytes()));
            (resp, t0.elapsed())
        });
        // Wait until fast.sh is running so its socketpair FD is open before slow forks.
        let wait_start = Instant::now();
        while !fast_started.exists() {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "round {round}: fast.sh did not start in time"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let p_slow = Arc::clone(&proxy);
        let h_slow = std::thread::spawn(move || {
            let body = format!(
                r#"{{"envelope_id":"slow-{round}","tool_name":"slow_tool","parameters":{{"msg":"hi"}}}}"#
            );
            p_slow.dispatch(&req_post("/evaluate", body.as_bytes()))
        });
        let (fast_resp, fast_elapsed) = h_fast.join().unwrap();
        let slow_resp = h_slow.join().unwrap();
        assert!(
            slow_started.exists(),
            "round {round}: slow.sh did not signal overlap"
        );
        assert_eq!(slow_resp.status, 200);
        assert_eq!(fast_resp.status, 200);
        assert_eq!(parse_resp_json(&slow_resp)["decision"], "allowed");
        assert_eq!(parse_resp_json(&fast_resp)["decision"], "allowed");
        assert!(
            fast_elapsed < Duration::from_millis(350),
            "round {round}: fast plugin blocked on slow child FD ({fast_elapsed:?})"
        );
    }
    let audit_text = fs::read_to_string(dir.join("decisions.jsonl")).unwrap();
    assert!(
        !audit_text.contains("plug-in failed"),
        "unexpected plug-in error in audit log: {audit_text}"
    );
}
