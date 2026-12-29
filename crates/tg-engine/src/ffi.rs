use std::ffi::{c_char, c_int, c_void};

pub const TG_F_TOOL: u32 = 0;
pub const TG_F_GROUP: u32 = 1;
pub const TG_F_AGENT: u32 = 2;
pub const TG_F_SESSION: u32 = 3;
pub const TG_F_ORG: u32 = 4;
pub const TG_F_ENVELOPE: u32 = 5;
pub const TG_F_AMOUNT: u32 = 7;
pub const TG_V_BAD_AMOUNT: u8 = 4;

pub const TG_NONE: u32 = 0xffff_ffff;

pub const TG_MAX_TOOLS: usize = 1024;
pub const TG_MAX_FIELDS: usize = 4096;
pub const TG_MAX_RULES: usize = 65536;
pub const TG_MAX_VALUES: usize = 16384;
pub const TG_ARENA_SIZE: usize = 8 * 1024 * 1024;
pub const TG_REASON_SIZE: usize = 65536;

pub const TG_S_POLICIES: usize = 3;
pub const TG_S_RULES: usize = 4;
pub const TG_S_COUNT: usize = 18;

pub const TG_ALLOW: u8 = 1;
pub const TG_FLAG: u8 = 2;
pub const TG_ASK: u8 = 3;
pub const TG_ACT_SHADOW: u8 = 5;

pub const TG_ENFORCE: u32 = 0;
pub const TG_SHADOW: u32 = 1;

pub const TG_OK: c_int = 0;
pub const TG_E_FILE: c_int = 1;
pub const TG_E_AGENT: c_int = 2;
pub const TG_E_JSON: c_int = 3;
pub const TG_E_SIZE: c_int = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgText {
    pub off: u32,
    pub len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgRange {
    pub first: u32,
    pub count: u32,
}

#[cfg(test)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgSettings {
    pub engine: TgText,
    pub policy_hash: TgText,
    pub log_path: TgText,
    pub flags: u32,
    pub caller_mode: u32,
    pub on_unreadable: u32,
    pub time_ms: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgPolicyRec {
    pub id: TgText,
    pub name: TgText,
    pub version: u32,
    pub mode: u32,
    pub flags: u32,
    pub tools: TgRange,
    pub groups: TgRange,
    pub orgs: TgRange,
    pub agents: TgRange,
    pub rules: TgRange,
    pub scans: TgRange,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgRuleRec {
    pub id: TgText,
    pub name: TgText,
    pub excerpt: TgText,
    pub response: TgText,
    pub log_head: TgText,
    pub log_mid: TgText,
    pub log_citation: TgText,
    pub policy: u32,
    pub effect: u32,
    pub code: TgRange,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgAnswer {
    pub head: TgText,
    pub tail: TgText,
    pub flags: u32,
    pub exit_code: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TgAgent {
    pub name: TgText,
    pub agent_id: TgText,
    pub session_id: TgText,
    pub org_id: TgText,
    pub default_tool: TgText,
    pub default_group: TgText,
    pub tools: TgRange,
    pub root: u32,
    pub flags: u32,
    pub allow: TgAnswer,
    pub ask: TgAnswer,
    pub deny: TgAnswer,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TgPolicy {
    pub base: *const u8,
    pub size: u32,
    pub max_prog: u32,
    pub sec: [*const c_void; TG_S_COUNT],
    pub count: [u32; TG_S_COUNT],
    pub tool_keys: [u8; TG_MAX_TOOLS],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TgValue {
    pub r#type: u8,
    pub flags: u8,
    pub next: u32,
    pub raw: *const u8,
    pub raw_len: u32,
    pub text: *const u8,
    pub text_len: u32,
    pub num: f64,
}

#[repr(C)]
pub struct TgCall {
    pub policy: *const TgPolicy,
    pub agent: *const TgAgent,
    pub first: *mut u32,
    pub last: *mut u32,
    pub count: *mut u32,
    pub values: [TgValue; TG_MAX_VALUES],
    pub used_values: u32,
    pub arena: *mut u8,
    pub arena_size: usize,
    pub arena_used: usize,
}

pub type CwdFn = unsafe extern "C" fn(*mut c_void, *mut c_char, usize) -> usize;
pub type ResolveFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, usize, *mut c_char, usize, *mut u32) -> usize;
pub type PluginFn = unsafe extern "C" fn(
    *mut c_void,
    *const TgPolicy,
    u32,
    *mut TgCall,
    *mut *const c_char,
    *mut usize,
) -> c_int;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TgHost {
    pub user: *mut c_void,
    pub cwd: Option<CwdFn>,
    pub resolve: Option<ResolveFn>,
    pub plugin: Option<PluginFn>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TgRuleResult {
    pub rule: u32,
    pub matched: u8,
    pub applied: u8,
    pub detail: *const c_char,
    pub detail_len: u32,
}

#[repr(C)]
pub struct TgResult {
    pub decision: u8,
    pub action: u8,
    pub mode: u8,
    pub near_miss: u8,
    pub blocked: *const c_char,
    pub policies: u32,
    pub rules: u32,
    pub triggered: u32,
    pub primary: u32,
    pub applied_primary: u32,
    pub count: u32,
    pub rule: *mut TgRuleResult,
}

#[cfg(test)]
#[repr(C)]
#[derive(Debug, Default)]
pub struct TgLayoutInfo {
    pub sz_text: usize,
    pub sz_range: usize,
    pub sz_settings: usize,
    pub sz_policy_rec: usize,
    pub sz_rule_rec: usize,
    pub sz_answer: usize,
    pub sz_agent: usize,
    pub sz_policy: usize,
    pub sz_value: usize,
    pub sz_call: usize,
    pub sz_host: usize,
    pub sz_rule_result: usize,
    pub sz_result: usize,

    pub off_pol_base: usize,
    pub off_pol_size: usize,
    pub off_pol_sec: usize,
    pub off_pol_count: usize,
    pub off_pol_tool_keys: usize,
    pub off_val_type: usize,
    pub off_val_flags: usize,
    pub off_val_next: usize,
    pub off_val_raw: usize,
    pub off_val_raw_len: usize,
    pub off_val_text: usize,
    pub off_val_text_len: usize,
    pub off_val_num: usize,
    pub off_call_policy: usize,
    pub off_call_agent: usize,
    pub off_call_first: usize,
    pub off_call_last: usize,
    pub off_call_count: usize,
    pub off_call_values: usize,
    pub off_call_used_values: usize,
    pub off_call_arena: usize,
    pub off_call_arena_size: usize,
    pub off_call_arena_used: usize,
    pub off_host_user: usize,
    pub off_host_cwd: usize,
    pub off_host_resolve: usize,
    pub off_host_plugin: usize,
    pub off_rr_rule: usize,
    pub off_rr_matched: usize,
    pub off_rr_applied: usize,
    pub off_rr_detail: usize,
    pub off_rr_detail_len: usize,
    pub off_res_decision: usize,
    pub off_res_action: usize,
    pub off_res_mode: usize,
    pub off_res_near_miss: usize,
    pub off_res_blocked: usize,
    pub off_res_policies: usize,
    pub off_res_rules: usize,
    pub off_res_triggered: usize,
    pub off_res_primary: usize,
    pub off_res_applied_primary: usize,
    pub off_res_count: usize,
    pub off_res_rule: usize,
    pub off_prec_id: usize,
    pub off_prec_name: usize,
    pub off_prec_version: usize,
    pub off_prec_mode: usize,
    pub off_prec_flags: usize,
    pub off_prec_rules: usize,
    pub off_rrec_id: usize,
    pub off_rrec_name: usize,
    pub off_rrec_excerpt: usize,
    pub off_rrec_response: usize,
    pub off_rrec_log_head: usize,
    pub off_rrec_log_mid: usize,
    pub off_rrec_log_citation: usize,
    pub off_rrec_policy: usize,
    pub off_rrec_effect: usize,
}

extern "C" {
    pub fn tg_field_values(c: *mut TgCall, field: u32) -> u32;
    pub fn tg_text_of(c: *mut TgCall, v: *mut TgValue, form: c_int, len: *mut u32) -> *const u8;
    pub static tg_os_host: TgHost;

    pub fn tg_error_text(error: c_int) -> *const c_char;
    pub fn tg_open(p: *mut TgPolicy, bytes: *const c_void, len: usize) -> c_int;
    pub fn tg_str(p: *const TgPolicy, t: TgText) -> *const c_char;
    pub fn tg_find_agent(p: *const TgPolicy, name: *const c_char) -> u32;
    pub fn tg_read_call(
        c: *mut TgCall,
        p: *const TgPolicy,
        agent: u32,
        json: *const c_void,
        len: usize,
        arena: *mut c_void,
        arena_size: usize,
    ) -> c_int;
    pub fn tg_decide(
        p: *const TgPolicy,
        c: *mut TgCall,
        host: *const TgHost,
        caller_mode: u32,
        r: *mut TgResult,
    );
    pub fn tg_reason(p: *const TgPolicy, r: *const TgResult, out: *mut c_char, cap: usize)
        -> usize;
    pub fn tg_message(
        p: *const TgPolicy,
        r: *const TgResult,
        out: *mut c_char,
        cap: usize,
    ) -> usize;
    pub fn tg_hook_run(
        rules: *const c_void,
        len: usize,
        agent: *const c_char,
        message: *const c_char,
    ) -> c_int;

    #[cfg(test)]
    pub fn tg_binding_layout_info(out: *mut TgLayoutInfo);
}
