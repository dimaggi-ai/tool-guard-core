use super::ffi::*;
use std::mem::{offset_of, size_of};

/// Verifies every repr(C) struct size and field offset against the C compiler.
#[test]
fn ffi_layout_matches_c_headers() {
    let mut c = TgLayoutInfo::default();
    unsafe { tg_binding_layout_info(&mut c) };

    assert_eq!(size_of::<TgText>(), c.sz_text);
    assert_eq!(size_of::<TgRange>(), c.sz_range);
    assert_eq!(size_of::<TgSettings>(), c.sz_settings);
    assert_eq!(size_of::<TgPolicyRec>(), c.sz_policy_rec);
    assert_eq!(size_of::<TgRuleRec>(), c.sz_rule_rec);
    assert_eq!(size_of::<TgAnswer>(), c.sz_answer);
    assert_eq!(size_of::<TgAgent>(), c.sz_agent);
    assert_eq!(size_of::<TgPolicy>(), c.sz_policy);
    assert_eq!(size_of::<TgValue>(), c.sz_value);
    assert_eq!(size_of::<TgCall>(), c.sz_call);
    assert_eq!(size_of::<TgHost>(), c.sz_host);
    assert_eq!(size_of::<TgRuleResult>(), c.sz_rule_result);
    assert_eq!(size_of::<TgResult>(), c.sz_result);

    assert_eq!(offset_of!(TgPolicy, base), c.off_pol_base);
    assert_eq!(offset_of!(TgPolicy, size), c.off_pol_size);
    assert_eq!(offset_of!(TgPolicy, sec), c.off_pol_sec);
    assert_eq!(offset_of!(TgPolicy, count), c.off_pol_count);
    assert_eq!(offset_of!(TgPolicy, tool_keys), c.off_pol_tool_keys);

    assert_eq!(offset_of!(TgValue, r#type), c.off_val_type);
    assert_eq!(offset_of!(TgValue, flags), c.off_val_flags);
    assert_eq!(offset_of!(TgValue, next), c.off_val_next);
    assert_eq!(offset_of!(TgValue, raw), c.off_val_raw);
    assert_eq!(offset_of!(TgValue, raw_len), c.off_val_raw_len);
    assert_eq!(offset_of!(TgValue, text), c.off_val_text);
    assert_eq!(offset_of!(TgValue, text_len), c.off_val_text_len);
    assert_eq!(offset_of!(TgValue, num), c.off_val_num);

    assert_eq!(offset_of!(TgCall, policy), c.off_call_policy);
    assert_eq!(offset_of!(TgCall, agent), c.off_call_agent);
    assert_eq!(offset_of!(TgCall, first), c.off_call_first);
    assert_eq!(offset_of!(TgCall, last), c.off_call_last);
    assert_eq!(offset_of!(TgCall, count), c.off_call_count);
    assert_eq!(offset_of!(TgCall, values), c.off_call_values);
    assert_eq!(offset_of!(TgCall, used_values), c.off_call_used_values);
    assert_eq!(offset_of!(TgCall, arena), c.off_call_arena);
    assert_eq!(offset_of!(TgCall, arena_size), c.off_call_arena_size);
    assert_eq!(offset_of!(TgCall, arena_used), c.off_call_arena_used);

    assert_eq!(offset_of!(TgHost, user), c.off_host_user);
    assert_eq!(offset_of!(TgHost, cwd), c.off_host_cwd);
    assert_eq!(offset_of!(TgHost, resolve), c.off_host_resolve);
    assert_eq!(offset_of!(TgHost, plugin), c.off_host_plugin);

    assert_eq!(offset_of!(TgRuleResult, rule), c.off_rr_rule);
    assert_eq!(offset_of!(TgRuleResult, matched), c.off_rr_matched);
    assert_eq!(offset_of!(TgRuleResult, applied), c.off_rr_applied);
    assert_eq!(offset_of!(TgRuleResult, detail), c.off_rr_detail);
    assert_eq!(offset_of!(TgRuleResult, detail_len), c.off_rr_detail_len);

    assert_eq!(offset_of!(TgResult, decision), c.off_res_decision);
    assert_eq!(offset_of!(TgResult, action), c.off_res_action);
    assert_eq!(offset_of!(TgResult, mode), c.off_res_mode);
    assert_eq!(offset_of!(TgResult, near_miss), c.off_res_near_miss);
    assert_eq!(offset_of!(TgResult, blocked), c.off_res_blocked);
    assert_eq!(offset_of!(TgResult, policies), c.off_res_policies);
    assert_eq!(offset_of!(TgResult, rules), c.off_res_rules);
    assert_eq!(offset_of!(TgResult, triggered), c.off_res_triggered);
    assert_eq!(offset_of!(TgResult, primary), c.off_res_primary);
    assert_eq!(
        offset_of!(TgResult, applied_primary),
        c.off_res_applied_primary
    );
    assert_eq!(offset_of!(TgResult, count), c.off_res_count);
    assert_eq!(offset_of!(TgResult, rule), c.off_res_rule);

    assert_eq!(offset_of!(TgPolicyRec, id), c.off_prec_id);
    assert_eq!(offset_of!(TgPolicyRec, name), c.off_prec_name);
    assert_eq!(offset_of!(TgPolicyRec, version), c.off_prec_version);
    assert_eq!(offset_of!(TgPolicyRec, mode), c.off_prec_mode);
    assert_eq!(offset_of!(TgPolicyRec, flags), c.off_prec_flags);
    assert_eq!(offset_of!(TgPolicyRec, rules), c.off_prec_rules);

    assert_eq!(offset_of!(TgRuleRec, id), c.off_rrec_id);
    assert_eq!(offset_of!(TgRuleRec, name), c.off_rrec_name);
    assert_eq!(offset_of!(TgRuleRec, excerpt), c.off_rrec_excerpt);
    assert_eq!(offset_of!(TgRuleRec, response), c.off_rrec_response);
    assert_eq!(offset_of!(TgRuleRec, log_head), c.off_rrec_log_head);
    assert_eq!(offset_of!(TgRuleRec, log_mid), c.off_rrec_log_mid);
    assert_eq!(offset_of!(TgRuleRec, log_citation), c.off_rrec_log_citation);
    assert_eq!(offset_of!(TgRuleRec, policy), c.off_rrec_policy);
    assert_eq!(offset_of!(TgRuleRec, effect), c.off_rrec_effect);
}
