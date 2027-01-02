/* Exports C sizeof and offsetof values so Rust tests verify every repr(C) definition. */
#include <stddef.h>
#include "tg_engine.h"

typedef struct {
    size_t sz_text, sz_range, sz_settings, sz_policy_rec, sz_rule_rec, sz_answer, sz_agent;
    size_t sz_policy, sz_value, sz_call, sz_host, sz_rule_result, sz_result;

    size_t off_pol_base, off_pol_size, off_pol_sec, off_pol_count, off_pol_tool_keys;
    size_t off_val_type, off_val_flags, off_val_next, off_val_raw, off_val_raw_len, off_val_text, off_val_text_len, off_val_num;
    size_t off_call_policy, off_call_agent, off_call_first, off_call_last, off_call_count, off_call_values;
    size_t off_call_used_values, off_call_arena, off_call_arena_size, off_call_arena_used;
    size_t off_host_user, off_host_cwd, off_host_resolve, off_host_plugin;
    size_t off_rr_rule, off_rr_matched, off_rr_applied, off_rr_detail, off_rr_detail_len;
    size_t off_res_decision, off_res_action, off_res_mode, off_res_near_miss, off_res_blocked;
    size_t off_res_policies, off_res_rules, off_res_triggered, off_res_primary, off_res_applied_primary, off_res_count, off_res_rule;
    size_t off_prec_id, off_prec_name, off_prec_version, off_prec_mode, off_prec_flags, off_prec_rules;
    size_t off_rrec_id, off_rrec_name, off_rrec_excerpt, off_rrec_response, off_rrec_log_head, off_rrec_log_mid, off_rrec_log_citation, off_rrec_policy, off_rrec_effect;
} tg_layout_info;

void tg_binding_layout_info(tg_layout_info *out) {
    out->sz_text = sizeof(tg_text);
    out->sz_range = sizeof(tg_range);
    out->sz_settings = sizeof(tg_settings);
    out->sz_policy_rec = sizeof(tg_policy_rec);
    out->sz_rule_rec = sizeof(tg_rule_rec);
    out->sz_answer = sizeof(tg_answer);
    out->sz_agent = sizeof(tg_agent);
    out->sz_policy = sizeof(tg_policy);
    out->sz_value = sizeof(tg_value);
    out->sz_call = sizeof(tg_call);
    out->sz_host = sizeof(tg_host);
    out->sz_rule_result = sizeof(tg_rule_result);
    out->sz_result = sizeof(tg_result);

    out->off_pol_base = offsetof(tg_policy, base);
    out->off_pol_size = offsetof(tg_policy, size);
    out->off_pol_sec = offsetof(tg_policy, sec);
    out->off_pol_count = offsetof(tg_policy, count);
    out->off_pol_tool_keys = offsetof(tg_policy, tool_keys);

    out->off_val_type = offsetof(tg_value, type);
    out->off_val_flags = offsetof(tg_value, flags);
    out->off_val_next = offsetof(tg_value, next);
    out->off_val_raw = offsetof(tg_value, raw);
    out->off_val_raw_len = offsetof(tg_value, raw_len);
    out->off_val_text = offsetof(tg_value, text);
    out->off_val_text_len = offsetof(tg_value, text_len);
    out->off_val_num = offsetof(tg_value, num);

    out->off_call_policy = offsetof(tg_call, policy);
    out->off_call_agent = offsetof(tg_call, agent);
    out->off_call_first = offsetof(tg_call, first);
    out->off_call_last = offsetof(tg_call, last);
    out->off_call_count = offsetof(tg_call, count);
    out->off_call_values = offsetof(tg_call, values);
    out->off_call_used_values = offsetof(tg_call, used_values);
    out->off_call_arena = offsetof(tg_call, arena);
    out->off_call_arena_size = offsetof(tg_call, arena_size);
    out->off_call_arena_used = offsetof(tg_call, arena_used);

    out->off_host_user = offsetof(tg_host, user);
    out->off_host_cwd = offsetof(tg_host, cwd);
    out->off_host_resolve = offsetof(tg_host, resolve);
    out->off_host_plugin = offsetof(tg_host, plugin);

    out->off_rr_rule = offsetof(tg_rule_result, rule);
    out->off_rr_matched = offsetof(tg_rule_result, matched);
    out->off_rr_applied = offsetof(tg_rule_result, applied);
    out->off_rr_detail = offsetof(tg_rule_result, detail);
    out->off_rr_detail_len = offsetof(tg_rule_result, detail_len);

    out->off_res_decision = offsetof(tg_result, decision);
    out->off_res_action = offsetof(tg_result, action);
    out->off_res_mode = offsetof(tg_result, mode);
    out->off_res_near_miss = offsetof(tg_result, near_miss);
    out->off_res_blocked = offsetof(tg_result, blocked);
    out->off_res_policies = offsetof(tg_result, policies);
    out->off_res_rules = offsetof(tg_result, rules);
    out->off_res_triggered = offsetof(tg_result, triggered);
    out->off_res_primary = offsetof(tg_result, primary);
    out->off_res_applied_primary = offsetof(tg_result, applied_primary);
    out->off_res_count = offsetof(tg_result, count);
    out->off_res_rule = offsetof(tg_result, rule);

    out->off_prec_id = offsetof(tg_policy_rec, id);
    out->off_prec_name = offsetof(tg_policy_rec, name);
    out->off_prec_version = offsetof(tg_policy_rec, version);
    out->off_prec_mode = offsetof(tg_policy_rec, mode);
    out->off_prec_flags = offsetof(tg_policy_rec, flags);
    out->off_prec_rules = offsetof(tg_policy_rec, rules);

    out->off_rrec_id = offsetof(tg_rule_rec, id);
    out->off_rrec_name = offsetof(tg_rule_rec, name);
    out->off_rrec_excerpt = offsetof(tg_rule_rec, excerpt);
    out->off_rrec_response = offsetof(tg_rule_rec, response);
    out->off_rrec_log_head = offsetof(tg_rule_rec, log_head);
    out->off_rrec_log_mid = offsetof(tg_rule_rec, log_mid);
    out->off_rrec_log_citation = offsetof(tg_rule_rec, log_citation);
    out->off_rrec_policy = offsetof(tg_rule_rec, policy);
    out->off_rrec_effect = offsetof(tg_rule_rec, effect);
}
