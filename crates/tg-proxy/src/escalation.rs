//! Escalation lifecycle store, durable resolution/expiry auditing, and
//! `/escalations` HTTP endpoints.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tg_audit::{
    DecisionReceipt, Timestamp, Trace, ACTION_ALLOWED, ACTION_DENIED, DECISION_ALLOWED,
    DECISION_DENIED, MODE_ENFORCEMENT,
};

use crate::chain::AuditError;
use crate::evaluate::{serialize_decision, unique_nanos, ActionEnvelope};
use crate::http::{percent_decode_path, Request, Response};
use crate::Proxy;

pub const DEFAULT_ESCALATION_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EscalationState {
    Registering,
    Pending,
    Approved,
    Denied,
    Expired,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize)]
pub struct Escalation {
    pub id: String,
    pub state: EscalationState,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver_reason: String,
    pub envelope: ActionEnvelope,
    #[serde(serialize_with = "serialize_decision")]
    decision: Arc<Trace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_receipt: Option<DecisionReceipt>,
}

struct StoredEntry {
    token: u64,
    esc: Escalation,
}

#[derive(Debug, Clone)]
pub struct Reservation {
    pub id: String,
    pub token: u64,
}

pub enum ResolveOutcome {
    NotFound,
    AlreadyResolved(Escalation),
    PastDue(Escalation),
    AuditFailed {
        escalation: Escalation,
        err: AuditError,
    },
    Resolved(Escalation),
}

pub struct ExpiryFailure {
    pub escalation: Escalation,
    pub err: AuditError,
}

type NowFn = Box<dyn Fn() -> Timestamp + Send + Sync>;

pub struct EscalationStore {
    inner: Mutex<StoreInner>,
    now: NowFn,
}

struct StoreInner {
    entries: HashMap<String, StoredEntry>,
    max_entries: usize,
    next_token: u64,
}

impl EscalationStore {
    pub fn new() -> Self {
        Self::with_cap_and_clock(DEFAULT_ESCALATION_MAX_ENTRIES, Box::new(Timestamp::now_utc))
    }

    pub fn with_cap_and_clock(max_entries: usize, now: NowFn) -> Self {
        Self {
            inner: Mutex::new(StoreInner {
                entries: HashMap::new(),
                max_entries,
                next_token: 1,
            }),
            now,
        }
    }

    fn current_time(&self) -> Timestamp {
        (self.now)().to_utc()
    }

    pub fn reserve(
        &self,
        envelope: ActionEnvelope,
        decision: &Trace,
        timeout_minutes: i64,
    ) -> Option<Reservation> {
        let mins = if timeout_minutes < 1 {
            15
        } else {
            timeout_minutes
        };
        let now = self.current_time();
        let expires_at = Timestamp::from_unix_utc(
            now.unix_secs().saturating_add(mins * 60),
            now.subsec_nanos(),
        )
        .unwrap_or(now);

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.entries.contains_key(&envelope.envelope_id) {
            return None;
        }
        if g.entries.len() >= g.max_entries && !evict_oldest_resolved_locked(&mut g.entries) {
            return None;
        }
        let token = g.next_token;
        g.next_token += 1;
        let id = envelope.envelope_id.clone();
        g.entries.insert(
            id.clone(),
            StoredEntry {
                token,
                esc: Escalation {
                    id: id.clone(),
                    state: EscalationState::Registering,
                    created_at: now,
                    expires_at,
                    resolved_at: None,
                    approver: String::new(),
                    approver_reason: String::new(),
                    envelope,
                    decision: Arc::new(decision.clone()),
                    resolution_receipt: None,
                },
            },
        );
        Some(Reservation { id, token })
    }

    pub fn publish_reserved(&self, res: &Reservation) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = g.entries.get_mut(&res.id) else {
            return false;
        };
        if entry.token != res.token || entry.esc.state != EscalationState::Registering {
            return false;
        }
        entry.esc.state = EscalationState::Pending;
        true
    }

    pub fn discard_reserved(&self, res: &Reservation) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let matches = g
            .entries
            .get(&res.id)
            .map(|e| e.token == res.token && e.esc.state == EscalationState::Registering)
            .unwrap_or(false);
        if matches {
            g.entries.remove(&res.id);
        }
        matches
    }

    pub fn get(&self, id: &str) -> Option<Escalation> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entries
            .get(id)
            .filter(|e| e.esc.state != EscalationState::Registering)
            .map(|e| e.esc.clone())
    }

    pub fn list(&self) -> Vec<Escalation> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entries
            .values()
            .filter(|e| e.esc.state != EscalationState::Registering)
            .map(|e| e.esc.clone())
            .collect()
    }

    pub fn resolve_audited<F>(
        &self,
        id: &str,
        approver: String,
        reason: String,
        approved: bool,
        before_commit: F,
    ) -> ResolveOutcome
    where
        F: FnOnce(&mut Escalation) -> Result<(), AuditError>,
    {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = g.entries.get_mut(id) else {
            return ResolveOutcome::NotFound;
        };
        if entry.esc.state == EscalationState::Registering {
            return ResolveOutcome::NotFound;
        }
        if entry.esc.state != EscalationState::Pending {
            return ResolveOutcome::AlreadyResolved(entry.esc.clone());
        }
        let now = self.current_time();
        if now >= entry.esc.expires_at {
            return ResolveOutcome::PastDue(entry.esc.clone());
        }

        let mut candidate = entry.esc.clone();
        candidate.resolved_at = Some(now);
        candidate.approver = approver;
        candidate.approver_reason = reason;
        candidate.state = if approved {
            EscalationState::Approved
        } else {
            EscalationState::Denied
        };

        if let Err(err) = before_commit(&mut candidate) {
            if err.indeterminate {
                candidate.state = EscalationState::Indeterminate;
                entry.esc = candidate;
            }
            return ResolveOutcome::AuditFailed {
                escalation: entry.esc.clone(),
                err,
            };
        }

        entry.esc = candidate;
        ResolveOutcome::Resolved(entry.esc.clone())
    }

    pub fn reap_expired_audited<F>(
        &self,
        mut before_commit: F,
    ) -> (Vec<Escalation>, Vec<ExpiryFailure>)
    where
        F: FnMut(&Escalation) -> Result<(), AuditError>,
    {
        let now = self.current_time();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut expired = Vec::new();
        let mut failures = Vec::new();

        for entry in g.entries.values_mut() {
            if entry.esc.state == EscalationState::Pending && now >= entry.esc.expires_at {
                let mut candidate = entry.esc.clone();
                candidate.state = EscalationState::Expired;
                candidate.resolved_at = Some(now);
                if let Err(err) = before_commit(&candidate) {
                    if err.indeterminate {
                        candidate.state = EscalationState::Indeterminate;
                        entry.esc = candidate;
                    }
                    failures.push(ExpiryFailure {
                        escalation: entry.esc.clone(),
                        err,
                    });
                    continue;
                }
                entry.esc = candidate;
                expired.push(entry.esc.clone());
            }
        }
        (expired, failures)
    }
}

fn evict_oldest_resolved_locked(entries: &mut HashMap<String, StoredEntry>) -> bool {
    let oldest = entries
        .values()
        .map(|entry| &entry.esc)
        .filter(|esc| {
            !matches!(
                esc.state,
                EscalationState::Pending | EscalationState::Registering
            )
        })
        .min_by_key(|esc| esc.resolved_at.unwrap_or(esc.created_at))
        .map(|esc| esc.id.clone());
    oldest.is_some_and(|id| entries.remove(&id).is_some())
}

#[derive(Serialize)]
struct EscalationList {
    escalations: Vec<Escalation>,
}

/// Written directly: a `serde_json::Value` cannot hold a number such as 1e400
/// that a stored call may contain.
#[derive(Serialize)]
struct Refusal {
    error: &'static str,
    escalation: Escalation,
    #[serde(skip_serializing_if = "str::is_empty")]
    message: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    resolution_hint: &'static str,
}

#[derive(Debug, Default, Deserialize)]
struct ResolveBody {
    #[serde(default)]
    approver: String,
    #[serde(default)]
    reason: String,
}

impl Proxy {
    pub fn handle_list_escalations(&self, req: &Request) -> Response {
        if req.method != "GET" {
            return Response::http_error(405, "GET only");
        }
        Response::json_value(
            200,
            &EscalationList {
                escalations: self.escalations.list(),
            },
        )
    }

    pub fn handle_escalation_by_id(&self, req: &Request) -> Response {
        let rest = req.path.strip_prefix("/escalations/").unwrap_or("");
        if rest.is_empty() {
            return Response::http_error(400, "missing escalation id");
        }
        let (raw_id, action) = match rest.split_once('/') {
            Some((i, a)) => (i, a),
            None => (rest, ""),
        };
        let id = percent_decode_path(raw_id);
        let id = id.as_str();

        match action {
            "" => {
                if req.method != "GET" {
                    return Response::http_error(405, "GET only");
                }
                match self.escalations.get(id) {
                    Some(e) => Response::json_value(200, &e),
                    None => Response::http_error(404, "not found"),
                }
            }
            "approve" | "deny" => {
                if req.method != "POST" {
                    return Response::http_error(405, "POST only");
                }
                if !self.check_approver_token(req) {
                    return Response::http_error(401, "approver token missing or invalid");
                }
                let limit = req.body.len().min(1 << 16);
                let body: ResolveBody =
                    serde_json::from_slice(&req.body[..limit]).unwrap_or_default();
                let approved = action == "approve";

                match self.escalations.resolve_audited(
                    id,
                    body.approver,
                    body.reason,
                    approved,
                    |candidate| {
                        let trace = self.emit_escalation_resolution(candidate, approved)?;
                        candidate.resolution_receipt = self.receipt_for_appended_trace(&trace);
                        Ok(())
                    },
                ) {
                    ResolveOutcome::NotFound => Response::http_error(404, "not found"),
                    ResolveOutcome::PastDue(e) => Response::json_value(
                        409,
                        &Refusal {
                            error: "escalation_past_due",
                            escalation: e,
                            message: "escalation is past expires_at and cannot be approved or denied while its expiry audit transition is pending",
                            resolution_hint: "do not authorize the action; allow the expiry reaper to publish expired after its audit record succeeds, repairing the audit writer if necessary",
                        },
                    ),
                    ResolveOutcome::AuditFailed { escalation, err } => {
                        let mut message = "escalation resolution was not committed because its audit record could not be written durably";
                        let mut hint =
                            "repair the audit writer, then retry this pending escalation";
                        if err.poisoned {
                            hint = "stop processing approvals; preserve, repair, and verify the audit log, then restart the proxy and have the originating action resubmitted with a fresh envelope ID; do not retry this escalation ID";
                        }
                        if escalation.state == EscalationState::Indeterminate {
                            message = "escalation resolution is indeterminate because a terminal audit record may exist but its durability could not be proven; no authorization was granted";
                        }
                        Response::json_value(
                            503,
                            &Refusal { error: "audit_append_failed", escalation, message, resolution_hint: hint },
                        )
                    }
                    ResolveOutcome::AlreadyResolved(e) => Response::json_value(
                        409,
                        &Refusal { error: "already resolved", escalation: e, message: "", resolution_hint: "" },
                    ),
                    ResolveOutcome::Resolved(e) => Response::json_value(200, &e),
                }
            }
            _ => Response::http_error(400, "unknown action; valid: approve | deny"),
        }
    }

    /// Constant-time SHA-256 comparison of the configured bearer token so unequal
    /// token lengths do not leak via timing.
    fn check_approver_token(&self, req: &Request) -> bool {
        if self.cfg.approver_token.is_empty() {
            return false;
        }
        let Some(got) = req
            .header("Authorization")
            .and_then(|a| a.strip_prefix("Bearer "))
        else {
            return false;
        };
        let expected = Sha256::digest(self.cfg.approver_token.as_bytes());
        let received = Sha256::digest(got.as_bytes());
        expected
            .iter()
            .zip(received.iter())
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0
    }

    fn emit_escalation_resolution(
        &self,
        e: &Escalation,
        approved: bool,
    ) -> Result<Trace, AuditError> {
        let (decision, action, verb) = if approved {
            (DECISION_ALLOWED, ACTION_ALLOWED, "approved")
        } else {
            (DECISION_DENIED, ACTION_DENIED, "denied")
        };
        let reason = format!(
            "escalation {} {verb} by {:?}: {}",
            e.id, e.approver, e.approver_reason
        );
        self.emit_escalation_trace(e, decision, action, &reason, "", "emitEscalationResolution")
    }

    pub fn emit_escalation_expiry(&self, e: &Escalation) -> Result<(), AuditError> {
        let reason = format!("escalation {} expired without approval", e.id);
        self.emit_escalation_trace(
            e,
            DECISION_DENIED,
            ACTION_DENIED,
            &reason,
            MODE_ENFORCEMENT,
            "emitEscalationExpiry",
        )
        .map(|_| ())
    }

    fn emit_escalation_trace(
        &self,
        e: &Escalation,
        decision: &str,
        action_taken: &str,
        reason: &str,
        mode: &str,
        tag: &str,
    ) -> Result<Trace, AuditError> {
        let mut trace = Trace {
            trace_id: format!("trc-{}", unique_nanos()),
            timestamp: Timestamp::now_utc(),
            org_id: e.envelope.org_id.clone(),
            envelope_id: e.envelope.envelope_id.clone(),
            agent_id: e.envelope.agent_id.clone(),
            agent_version: e.envelope.agent_version.clone(),
            session_id: e.envelope.session_id.clone(),
            turn_number: e.envelope.turn_number,
            tool_name: e.envelope.tool_name.clone(),
            tool_group: e.envelope.tool_group.clone(),
            amount: e.decision.amount,
            amount_parse_status: e.decision.amount_parse_status.clone(),
            decision: decision.to_string(),
            action_taken: action_taken.to_string(),
            decision_reason: reason.to_string(),
            mode: mode.to_string(),
            ..Trace::default()
        };
        self.append_logged(&mut trace, "", true, tag)?;
        Ok(trace)
    }
}
