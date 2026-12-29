//! Safe Rust binding for the Tool Guard C engine (`engine/`).
//! All `unsafe` code for the Rust workspace is confined to this crate.

mod ffi;

use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::fmt;
use std::mem::MaybeUninit;
use std::ptr;

use ffi::*;

/// Core call attributes extracted directly from the C engine's fixed fields 0..7.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub tool: String,
    pub group: String,
    pub agent: String,
    pub session: String,
    pub org: String,
    pub envelope: String,
    pub amount: f64,
    pub amount_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Mode {
    Enforcement = TG_ENFORCE,
    Shadow = TG_SHADOW,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Enforcement => "enforcement",
            Mode::Shadow => "shadow",
        }
    }

    fn from_code(v: u8) -> Self {
        if v as u32 == TG_SHADOW {
            Mode::Shadow
        } else {
            Mode::Enforcement
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Flag,
    Escalate,
    Deny,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Flag => "flag",
            Effect::Escalate => "escalate",
            Effect::Deny => "deny",
        }
    }

    fn from_code(v: u32) -> Self {
        match v as u8 {
            TG_ALLOW => Effect::Allow,
            TG_FLAG => Effect::Flag,
            TG_ASK => Effect::Escalate,
            _ => Effect::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Flagged,
    Escalated,
    Denied,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allowed => "allowed",
            Decision::Flagged => "flagged",
            Decision::Escalated => "escalated",
            Decision::Denied => "denied",
        }
    }

    fn from_code(v: u8) -> Self {
        match v {
            TG_ALLOW => Decision::Allowed,
            TG_FLAG => Decision::Flagged,
            TG_ASK => Decision::Escalated,
            _ => Decision::Denied,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionTaken {
    Allowed,
    AllowedShadow,
    Flagged,
    Escalated,
    Denied,
}

impl ActionTaken {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionTaken::Allowed => "allowed",
            ActionTaken::AllowedShadow => "allowed_shadow",
            ActionTaken::Flagged => "flagged",
            ActionTaken::Escalated => "escalated",
            ActionTaken::Denied => "denied",
        }
    }

    fn from_code(v: u8) -> Self {
        match v {
            TG_ALLOW => ActionTaken::Allowed,
            TG_ACT_SHADOW => ActionTaken::AllowedShadow,
            TG_FLAG => ActionTaken::Flagged,
            TG_ASK => ActionTaken::Escalated,
            _ => ActionTaken::Denied,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidFile(String),
    UnknownAgent(String),
    InvalidJson(String),
    InputTooLarge(String),
    EngineLimit(String),
    NulInArg,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidFile(s) => write!(f, "invalid rules file: {s}"),
            Error::UnknownAgent(s) => write!(f, "unknown agent: {s}"),
            Error::InvalidJson(s) => write!(f, "invalid call json: {s}"),
            Error::InputTooLarge(s) => write!(f, "input too large: {s}"),
            Error::EngineLimit(s) => write!(f, "engine limit reached: {s}"),
            Error::NulInArg => write!(f, "interior NUL byte in argument"),
        }
    }
}

impl std::error::Error for Error {}

fn map_c_error(code: c_int) -> Error {
    let full = unsafe {
        let ptr = tg_error_text(code);
        if ptr.is_null() {
            format!("engine error {code}")
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    match code {
        TG_E_FILE => Error::InvalidFile(full),
        TG_E_AGENT => Error::UnknownAgent(full),
        TG_E_JSON => Error::InvalidJson(full),
        TG_E_SIZE => Error::InputTooLarge(full),
        _ => Error::EngineLimit(full),
    }
}

/// One evaluated rule returned by `Engine::decide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOutcome {
    pub policy_id: String,
    pub policy_version: u32,
    pub rule_id: String,
    pub rule_name: String,
    pub effect: Effect,
    pub matched: bool,
    pub applied: bool,
    pub detail: String,
    pub excerpt: String,
    /// Raw JSON object of the rule's citation (from `tg_rule_rec.log_citation`).
    pub citation_json: String,
    /// Raw `log_mid` fragment (contains `"severity":"..."`).
    pub log_mid: String,
}

/// Complete decision output from `Engine::decide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub decision: Decision,
    pub action_taken: ActionTaken,
    pub effective_mode: Mode,
    pub is_near_miss: bool,
    pub blocked: Option<String>,
    pub policies_matched: u32,
    pub rules_evaluated: u32,
    pub rules_triggered: u32,
    pub primary_index: Option<usize>,
    pub applied_primary_index: Option<usize>,
    pub rule_results: Vec<RuleOutcome>,
    pub reason: String,
    pub message: String,
    pub suggested_response: String,
}

/// Copies raw `.tgp` bytes into an 8-byte aligned heap buffer whose address stays fixed.
fn align_bytes_8(bytes: &[u8]) -> Box<[u64]> {
    let mut aligned = vec![0u64; bytes.len().div_ceil(8).max(1)].into_boxed_slice();
    // The allocation covers the entire input, including a partial final word.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), aligned.as_mut_ptr().cast(), bytes.len()) };
    aligned
}

/// Opened, validated Tool Guard rules file. Safe to share across threads (`Send + Sync`).
pub struct Engine {
    _aligned: Box<[u64]>,
    policy: TgPolicy,
}

// Safety: tg_policy is read-only after tg_open and points solely into `_aligned`,
// which is immutable and pinned on the heap for the lifetime of `Engine`.
unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

struct ThreadScratch {
    call: Box<MaybeUninit<TgCall>>,
    result: Box<MaybeUninit<TgResult>>,
    arena: Vec<u8>,
    text_buf: Vec<u8>,
}

impl ThreadScratch {
    fn new() -> Self {
        Self {
            call: Box::new(MaybeUninit::uninit()),
            result: Box::new(MaybeUninit::uninit()),
            arena: vec![0u8; TG_ARENA_SIZE],
            text_buf: vec![0u8; TG_REASON_SIZE],
        }
    }
}

thread_local! {
    static SCRATCH: RefCell<ThreadScratch> = RefCell::new(ThreadScratch::new());
}

// Engine text spans are length-delimited and may contain NUL. Empty spans can be null.
unsafe fn copy_text(ptr: *const u8, len: u32) -> String {
    if ptr.is_null() || len == 0 {
        return String::new();
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len as usize)).into_owned()
}

fn read_c_buf<F>(buf: &mut [u8], f: F) -> String
where
    F: FnOnce(*mut c_char, usize) -> usize,
{
    let full_len = f(buf.as_mut_ptr() as *mut c_char, buf.len());
    let actual = full_len.min(buf.len().saturating_sub(1));
    String::from_utf8_lossy(&buf[..actual]).into_owned()
}

impl Engine {
    /// Validates and opens a compiled `.tgp` rules file.
    pub fn open(bytes: Vec<u8>) -> Result<Self, Error> {
        let aligned = align_bytes_8(&bytes);
        let mut policy = MaybeUninit::<TgPolicy>::uninit();
        let rc = unsafe { tg_open(policy.as_mut_ptr(), aligned.as_ptr().cast(), bytes.len()) };
        if rc != TG_OK {
            return Err(map_c_error(rc));
        }
        Ok(Self {
            _aligned: aligned,
            policy: unsafe { policy.assume_init() },
        })
    }

    /// Evaluates one JSON call under the named agent format and caller mode.
    pub fn decide(&self, agent: &str, json: &[u8], mode: Mode) -> Result<Outcome, Error> {
        self.with_read(agent, json, |_facts, call| call.decide(mode))
    }

    /// Reads one JSON call into the thread-local engine buffer, extracts `Facts`,
    /// and passes an `ActiveCall` handle to `f` so callers can inspect facts before
    /// deciding (without re-reading the JSON) or optionally decide on augmented JSON.
    pub fn with_read<R>(
        &self,
        agent: &str,
        json: &[u8],
        f: impl FnOnce(Facts, &mut ActiveCall<'_>) -> R,
    ) -> Result<R, Error> {
        let c_agent = CString::new(agent).map_err(|_| Error::NulInArg)?;
        let agent_idx = unsafe { tg_find_agent(&self.policy, c_agent.as_ptr()) };
        if agent_idx == TG_NONE {
            return Err(Error::UnknownAgent(agent.to_string()));
        }

        SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let mut active = ActiveCall {
                policy: &self.policy,
                agent_idx,
                original: json,
                loaded: false,
                scratch: &mut scratch,
            };
            active.read(json)?;
            active.loaded = true;
            let facts = unsafe { extract_facts(active.scratch.call.as_mut_ptr()) };
            Ok(f(facts, &mut active))
        })
    }
}

/// Active engine call backed by the thread-local scratch arena.
/// Borrows the original JSON slice so `decide` can never read a dropped buffer.
pub struct ActiveCall<'a> {
    policy: &'a TgPolicy,
    agent_idx: u32,
    original: &'a [u8],
    loaded: bool,
    scratch: &'a mut ThreadScratch,
}

impl ActiveCall<'_> {
    /// Re-read only when the caller has augmented the original envelope.
    /// Marks the scratch call unloaded before reading so a later `decide()`
    /// reloads `original` instead of reading pointers into a dropped buffer.
    pub fn decide_json(&mut self, json: &[u8], mode: Mode) -> Result<Outcome, Error> {
        self.loaded = false;
        self.read(json)?;
        Ok(self.decide_loaded(mode))
    }

    fn read(&mut self, json: &[u8]) -> Result<(), Error> {
        let s = &mut self.scratch;
        let rc = unsafe {
            tg_read_call(
                s.call.as_mut_ptr(),
                self.policy,
                self.agent_idx,
                json.as_ptr().cast(),
                json.len(),
                s.arena.as_mut_ptr().cast(),
                s.arena.len(),
            )
        };
        if rc != TG_OK {
            return Err(map_c_error(rc));
        }
        Ok(())
    }

    pub fn decide(&mut self, mode: Mode) -> Outcome {
        if !self.loaded {
            if let Err(err) = self.read(self.original) {
                return Outcome {
                    decision: Decision::Denied,
                    action_taken: ActionTaken::Denied,
                    effective_mode: mode,
                    is_near_miss: false,
                    blocked: Some(err.to_string()),
                    policies_matched: 0,
                    rules_evaluated: 0,
                    rules_triggered: 0,
                    primary_index: None,
                    applied_primary_index: None,
                    rule_results: Vec::new(),
                    reason: String::new(),
                    message: String::new(),
                    suggested_response: String::new(),
                };
            }
            self.loaded = true;
        }
        self.decide_loaded(mode)
    }

    fn decide_loaded(&mut self, mode: Mode) -> Outcome {
        let policy = self.policy;
        let s = &mut self.scratch;
        // tg_open checked the section offsets. The policy and call buffers stay
        // alive until every returned span has been copied.
        let text = |t: TgText| unsafe { copy_text(tg_str(policy, t).cast(), t.len) };
        let call_ptr = s.call.as_mut_ptr();
        let res_ptr = s.result.as_mut_ptr();
        unsafe {
            tg_decide(policy, call_ptr, &tg_os_host, mode as u32, res_ptr);
        }
        let r = unsafe { &*res_ptr };

        let decision = Decision::from_code(r.decision);
        let action_taken = ActionTaken::from_code(r.action);
        let blocked = if r.blocked.is_null() {
            None
        } else {
            Some(unsafe { CStr::from_ptr(r.blocked).to_string_lossy().into_owned() })
        };

        let rules_base = policy.sec[TG_S_RULES] as *const TgRuleRec;
        let policies_base = policy.sec[TG_S_POLICIES] as *const TgPolicyRec;
        let primary_index = (r.primary != TG_NONE).then_some(r.primary as usize);
        let applied_primary_index =
            (r.applied_primary != TG_NONE).then_some(r.applied_primary as usize);
        let response_index = match (decision, action_taken) {
            (Decision::Allowed, _) => None,
            (_, ActionTaken::AllowedShadow) => primary_index,
            _ => applied_primary_index,
        };
        let rules_count = policy.count[TG_S_RULES] as usize;
        let policies_count = policy.count[TG_S_POLICIES] as usize;
        let mut suggested_response = String::new();
        let mut rule_results = Vec::with_capacity((r.count as usize).min(TG_MAX_RULES));
        for index in 0..(r.count as usize).min(rules_count) {
            // A successful decision stores count contiguous records in the live arena.
            let rr = unsafe { &*r.rule.add(index) };
            if (rr.rule as usize) >= rules_count {
                continue;
            }
            let rrec = unsafe { &*rules_base.add(rr.rule as usize) };
            if (rrec.policy as usize) >= policies_count {
                continue;
            }
            let prec = unsafe { &*policies_base.add(rrec.policy as usize) };
            if response_index == Some(index) {
                suggested_response = text(rrec.response);
            }
            rule_results.push(RuleOutcome {
                policy_id: text(prec.id),
                policy_version: prec.version,
                rule_id: text(rrec.id),
                rule_name: text(rrec.name),
                effect: Effect::from_code(rrec.effect),
                matched: rr.matched != 0,
                applied: rr.applied != 0,
                detail: unsafe { copy_text(rr.detail.cast(), rr.detail_len) },
                excerpt: text(rrec.excerpt),
                citation_json: text(rrec.log_citation),
                log_mid: text(rrec.log_mid),
            });
        }

        let reason = read_c_buf(&mut s.text_buf, |out, cap| unsafe {
            tg_reason(policy, r, out, cap)
        });
        let message = read_c_buf(&mut s.text_buf, |out, cap| unsafe {
            tg_message(policy, r, out, cap)
        });

        Outcome {
            decision,
            action_taken,
            effective_mode: Mode::from_code(r.mode),
            is_near_miss: r.near_miss != 0,
            blocked,
            policies_matched: r.policies,
            rules_evaluated: r.rules,
            rules_triggered: r.triggered,
            primary_index,
            applied_primary_index,
            rule_results,
            reason,
            message,
            suggested_response,
        }
    }
}

unsafe fn read_field_text(call: *mut TgCall, field: u32) -> String {
    debug_assert!((field as usize) < TG_MAX_FIELDS);
    let idx = tg_field_values(call, field);
    if idx == TG_NONE || (idx as usize) >= TG_MAX_VALUES {
        return String::new();
    }
    let v = ptr::addr_of_mut!((*call).values[idx as usize]);
    let mut len: u32 = 0;
    let ptr = tg_text_of(call, v, 0, &mut len);
    copy_text(ptr, len)
}

unsafe fn extract_facts(call: *mut TgCall) -> Facts {
    let tool = read_field_text(call, TG_F_TOOL);
    let group = read_field_text(call, TG_F_GROUP);
    let agent = read_field_text(call, TG_F_AGENT);
    let session = read_field_text(call, TG_F_SESSION);
    let org = read_field_text(call, TG_F_ORG);
    let envelope = read_field_text(call, TG_F_ENVELOPE);
    let amt_idx = tg_field_values(call, TG_F_AMOUNT);
    let (amount, amount_ok) = if amt_idx == TG_NONE || (amt_idx as usize) >= TG_MAX_VALUES {
        (0.0, true)
    } else {
        let v = ptr::addr_of!((*call).values[amt_idx as usize]);
        ((*v).num, ((*v).flags & TG_V_BAD_AMOUNT) == 0)
    };
    Facts {
        tool,
        group,
        agent,
        session,
        org,
        envelope,
        amount,
        amount_ok,
    }
}

/// Runs the complete C hook (`tg_hook_run`) on stdin/stdout/stderr and returns the exit code.
pub fn run_hook(rules: Result<&[u8], &str>, agent: &str) -> i32 {
    let Ok(c_agent) = CString::new(agent) else {
        return 2;
    };
    match rules {
        Ok(bytes) => {
            let aligned = align_bytes_8(bytes);
            unsafe {
                tg_hook_run(
                    aligned.as_ptr().cast(),
                    bytes.len(),
                    c_agent.as_ptr(),
                    ptr::null(),
                )
            }
        }
        Err(msg) => {
            let c_msg = CString::new(msg).unwrap_or_else(|_| c"hook error".to_owned());
            unsafe { tg_hook_run(ptr::null(), 0, c_agent.as_ptr(), c_msg.as_ptr()) }
        }
    }
}

#[cfg(test)]
mod tests;
