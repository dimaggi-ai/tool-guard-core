#define _POSIX_C_SOURCE 200809L
#include "os.h"
#include <stdio.h>
#include <stdlib.h>

void hex_hash(str data, char out[65]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t hash[32];
    tg_sha256(data.s, data.n, hash);
    for (unsigned i = 0; i < 32; i++) {
        out[2 * i] = hex[hash[i] >> 4];
        out[2 * i + 1] = hex[hash[i] & 15];
    }
    out[64] = 0;
}
static void quoted(buf *b, str s) {
    byte(b, '"');
    escape(b, s);
    byte(b, '"');
}
static void key(buf *b, const char *k) {
    add(b, ",\"");
    add(b, k);
    add(b, "\":");
}
static void string(buf *b, const char *k, str s) {
    key(b, k);
    quoted(b, s);
}
static void integer(buf *b, const char *k, uint64_t n) {
    char tmp[32];
    sprintf(tmp, "%llu", (unsigned long long)n);
    key(b, k);
    add(b, tmp);
}
static void results(buf *b, const tg_policy *p, const tg_result *r, bool applied) {
    bool comma = false;
    byte(b, '[');
    for (unsigned i = 0; i < r->count;) {
        unsigned j = i;
        const tg_rule_rec *first = &RULE(p, r->rule[i].rule);
        bool any = false;
        do { any |= r->rule[j++].matched; } while (j < r->count && RULE(p, r->rule[j].rule).policy == first->policy);
        for (unsigned k = i; k < j; k++) {
            const tg_rule_result *x = r->rule + k;
            if (applied ? !x->applied : (!x->matched && (any || k != i))) continue;
            const tg_rule_rec *a = &RULE(p, x->rule);
            if (comma) byte(b, ',');
            comma = true;
            put(b, txt(p, a->log_head));
            add(b, x->matched ? "true" : "false");
            put(b, txt(p, a->log_mid));
            if (x->matched && x->detail_len) escape(b, (str){(const uint8_t *)x->detail, x->detail_len});
            add(b, "\"}");
        }
        i = j;
    }
    byte(b, ']');
}
static void citation(buf *b, const tg_policy *p, const tg_result *r, uint32_t i) {
    if (i == TG_NONE) add(b, "null");
    else put(b, txt(p, RULE(p, r->rule[i].rule).log_citation));
}
// Rebuild the last hook record only. Older writers omit empty members and
// escape HTML, so hashing the raw line would reject valid existing logs.
static str raw(tg_value v) { return (str){v.raw, v.raw_len}; }
static bool scalar(buf *b, tg_value v, unsigned type) {
    if (!v.type || v.type == TG_T_NULL) {
        add(b, type == TG_T_TEXT ? "\"\"" : type == TG_T_BOOL ? "false" : "0");
        return true;
    }
    if (v.type != type) return false;
    if (type != TG_T_TEXT || v.text) {
        put(b, raw(v));
        return true;
    }
    char local[512];
    size_t cap = v.raw_len;
    buf tmp = {cap > sizeof local ? malloc(cap) : local, 0, cap};
    if (!tmp.s) return false;
    bool ok = decode(&tmp, raw(v));
    if (ok) quoted(b, view(tmp));
    if (tmp.s != local) free(tmp.s);
    return ok;
}
static bool old_citation(buf *b, tg_value v, bool nullable) {
    const char *names[] = {"document_id", "document_title", "section", "page", "line", "excerpt", NULL};
    tg_value fields[6] = {{0}};
    if (v.type == TG_T_OBJECT) {
        if (!json_object(raw(v), names, fields)) return false;
    } else if (v.type && v.type != TG_T_NULL) return false;
    else if (nullable) {
        add(b, "null");
        return true;
    }
    byte(b, '{');
    for (int i = 0; i < 6; i++) {
        if (i) byte(b, ',');
        quoted(b, lit(names[i]));
        byte(b, ':');
        if (!scalar(b, fields[i], i == 3 || i == 4 ? TG_T_NUMBER : TG_T_TEXT)) return false;
    }
    byte(b, '}');
    return true;
}
// The grammar has already checked the array. Locate one whole object.
static str item(str *list) {
    const uint8_t *start = NULL;
    unsigned depth = 0;
    bool quote = false;
    while (list->n) {
        uint8_t x = *list->s++;
        list->n--;
        if (quote && x == '\\' && list->n) {
            list->s++;
            list->n--;
            continue;
        }
        if (x == '"') quote = !quote;
        if (quote) continue;
        if (x == '{') {
            if (!depth++) start = list->s - 1;
        } else if (x == '}' && depth && !--depth) return (str){start, (uint32_t)(list->s - start)};
        else if (!depth && !strchr("[], \t\r\n", x)) return lit("invalid");
    }
    return (str){0};
}
static bool old_results(buf *b, tg_value v) {
    if (!v.type || v.type == TG_T_NULL) {
        add(b, "[]");
        return true;
    }
    if (v.type != TG_T_LIST) return false;
    const char *names[] = {"rule_id", "rule_name", "policy_id", "policy_version", "matched",
                           "effect",  "severity",  "citation",  "details",        NULL};
    str list = raw(v), row;
    bool comma = false;
    byte(b, '[');
    while ((row = item(&list)).n) {
        tg_value fields[9] = {{0}};
        if (!json_object(row, names, fields)) return false;
        if (comma) byte(b, ',');
        comma = true;
        byte(b, '{');
        for (int i = 0; i < 9; i++) {
            if (i) byte(b, ',');
            quoted(b, lit(names[i]));
            byte(b, ':');
            if (i == 7) {
                if (!old_citation(b, fields[i], false)) return false;
            } else if (!scalar(b, fields[i], i == 3 ? TG_T_NUMBER : i == 4 ? TG_T_BOOL : TG_T_TEXT)) return false;
        }
        byte(b, '}');
    }
    byte(b, ']');
    return true;
}
// As with put(), return the required size even if the buffer was too small.
static size_t canonical_tail(const tg_value *v, const char *const *names, char *scratch, size_t cap) {
    buf b = {scratch, 0, cap};
    add(&b, "{\"_canonical_v\":\"v2\"");
    for (int i = 1; names[i]; i++) {
        if (i == 11 || i == 30) {
            double d = 0;
            if (v[i].type && (v[i].type != TG_T_NUMBER || !tg_parse_number(v[i].raw, v[i].raw_len, &d))) return 0;
            if (i == 11) {
                uint64_t bits;
                memcpy(&bits, &d, 8);
                integer(&b, "amount_bits", bits);
            } else {
                if (d < 0 || d >= 9e15) return 0;
                integer(&b, "evaluation_duration_micros", (uint64_t)(1000 * d + 0.5));
            }
        } else if (i == 31) {
            if (v[i].type && v[i].type != TG_T_NULL) return 0;
            add(&b, ",\"deep_eval\":null");
        } else {
            key(&b, names[i]);
            if (i == 20 || i == 21) {
                if (!old_results(&b, v[i])) return 0;
            } else if (i == 22 || i == 23) {
                if (!old_citation(&b, v[i], true)) return 0;
            } else if (i == 27) add(&b, "\"\"");
            else if (!scalar(&b, v[i], i == 25 ? TG_T_BOOL : (i == 8 || (i >= 17 && i <= 19)) ? TG_T_NUMBER : TG_T_TEXT))
                return 0;
        }
    }
    byte(&b, '}');
    return b.n;
}
// The last record must be intact. 0.7 and older hashed other fields: here only the form of such a
// record counts, tg verify recalculates it.
static bool verify_tail(str row, char *scratch, char prev[72]) {
    const char *names[] = {"_canonical_v",
                           "trace_id",
                           "timestamp",
                           "org_id",
                           "envelope_id",
                           "agent_id",
                           "agent_version",
                           "session_id",
                           "turn_number",
                           "tool_name",
                           "tool_group",
                           "amount",
                           "amount_parse_status",
                           "decision",
                           "action_taken",
                           "decision_reason",
                           "mode",
                           "policies_matched",
                           "rules_evaluated",
                           "rules_triggered",
                           "rule_results",
                           "applied_rule_results",
                           "primary_citation",
                           "applied_primary_citation",
                           "suggested_response",
                           "is_near_miss",
                           "escalated_to",
                           "trace_hash",
                           "previous_trace_hash",
                           "signed_by",
                           "evaluation_duration_ms",
                           "deep_eval_result",
                           "engine_version",
                           "policy_set_hash",
                           "schema_version",
                           NULL};
    tg_value v[sizeof names / sizeof *names] = {{0}};
    if (!valid_utf8(row) || !json_object(row, names, v) || !v[1].raw || !v[2].raw || !v[13].raw || v[27].text_len != 71 ||
        memcmp(v[27].text, "sha256:", 7))
        return false;
    if (!v[0].type || eq(string_of(v), lit("v1"))) {
        const int later[] = {12, 21, 23, 32, 33, 34};
        for (int i = 0; i < 6; i++)
            if (v[later[i]].type) return false;
        for (const uint8_t *x = v[27].text + 7; x < v[27].text + 71; x++)
            if (hex(*x) > 15 || (*x >= 'A' && *x <= 'F')) return false;
        memcpy(prev, v[27].text, 71);
        return true;
    }
    if (!eq(string_of(v), lit("v2"))) return false;
    size_t n = canonical_tail(v, names, scratch, LOG_MAX + 2);
    if (!n) return false;
    // The size limit applies to the stored JSON. Reinstating empty fields omitted
    // by 0.8.1 can make the canonical bytes larger, especially in rule lists.
    char *expanded = NULL;
    if (n > LOG_MAX + 2) {
        if (n > 3 * LOG_MAX) return false;
        expanded = malloc(n);
        if (!expanded) return false;
        if (canonical_tail(v, names, expanded, n) != n) {
            free(expanded);
            return false;
        }
    }
    memcpy(prev, "sha256:", 7);
    hex_hash((str){(const uint8_t *)(expanded ? expanded : scratch), (uint32_t)n}, prev + 7);
    free(expanded);
    return !memcmp(v[27].text, prev, 71);
}
// The beginning of a record that a crash or a power failure cut off. Its call got no answer.
static bool torn(str row) {
    str head[] = {lit("{\"_canonical_v\":\"v2\",\"trace_id\":\"trc-"), lit("{\"trace_id\":\"trc-")};
    const char *none[] = {NULL};
    while (row.n && !row.s[row.n - 1]) row.n--; // some file systems leave zeros
    for (int i = 0; i < 2; i++)
        if (!memcmp(row.s, head[i].s, row.n < head[i].n ? row.n : head[i].n)) return !json_object(row, none, NULL);
    return false;
}
static bool previous(journal log, char *data, char prev[72], bool *sep) {
    size_t n, cap = 8192, drop = 0;
    for (;;) {
        // A torn write can follow a full record. Read past the torn bytes
        // into the scratch area, then reuse that space to verify the record.
        if (!os_tail(log, data, cap + drop, &n) || n < drop) return false;
        n -= drop;
        size_t end = n;
        *sep = end && data[end - 1] != '\n';
        while (end && (data[end - 1] == '\n' || data[end - 1] == '\r')) end--;
        size_t start = end;
        while (start && data[start - 1] != '\n') start--;
        if (!start && n == cap) {
            if (cap == LOG_MAX + 4) return false;
            cap = LOG_MAX + 4;
            continue;
        }
        if (!end) break;
        if (end - start > LOG_MAX) return false;
        str row = {(uint8_t *)data + start, (uint32_t)(end - start)};
        if (verify_tail(row, data + LOG_MAX + 4, prev)) break;
        if (drop || !*sep || !torn(row)) return false;
        drop = n - start; // cut it off only behind a good record or in front of nothing
    }
    return !drop || os_cut(log, drop);
}
static str attr(tg_call *c, unsigned f, str fallback) {
    tg_value *v = first(c, f);
    return v ? string_of(v) : fallback;
}
static const char *record(journal log, char *data, tg_call *c, const tg_result *r, str why, uint64_t us, bool unreadable) {
    const tg_policy *p = c->policy;
    const tg_settings *s = &SET(p);
    const tg_agent *a = c->agent;
    char prev[72] = {0}, id[40], timebuf[64], eid[40];
    bool sep = false;
    if (!previous(log, data, prev, &sep)) return "the last record of the audit log is damaged";
    uint64_t now = os_time(true);
    uint64_t secs = now / 1000000000;
    uint64_t z = secs / 86400 + 719468;
    uint64_t era = z / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    uint64_t y = (uint64_t)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned day = doy - (153 * mp + 2) / 5 + 1;
    unsigned mon = mp < 10 ? mp + 3 : mp - 9;
    y += (mon <= 2);
    if (y > 9999) return "no valid time for the audit log";
    unsigned tod = (unsigned)(secs % 86400);
    sprintf(timebuf, "%04u-%02u-%02uT%02u:%02u:%02u",
            (unsigned)y, mon, day, tod / 3600, (tod / 60) % 60, tod % 60);
    sprintf(timebuf + 19, ".%09u", (unsigned)(now % 1000000000));
    unsigned k = 29;
    while (timebuf[k - 1] == '0') k--;
    if (k == 20) k--;
    strcpy(timebuf + k, "Z");
    sprintf(id, "trc-%llu", (unsigned long long)now);
    sprintf(eid, "hook-%llu", (unsigned long long)now);
    tg_value *amount = first(c, TG_F_AMOUNT);
    double d = amount ? amount->num : 0;
    uint64_t bits;
    memcpy(&bits, &d, 8);
    buf b = {data, 0, LOG_MAX};
    add(&b, "{\"_canonical_v\":\"v2\"");
    string(&b, "trace_id", lit(id));
    string(&b, "timestamp", lit(timebuf));
    string(&b, "org_id", attr(c, TG_F_ORG, txt(p, a->org_id)));
    string(&b, "envelope_id", attr(c, TG_F_ENVELOPE, lit(eid)));
    string(&b, "agent_id", attr(c, TG_F_AGENT, txt(p, a->agent_id)));
    add(&b, ",\"agent_version\":\"\"");
    string(&b, "session_id", attr(c, TG_F_SESSION, txt(p, a->session_id)));
    integer(&b, "turn_number", 0);
    string(&b, "tool_name", attr(c, TG_F_TOOL, lit("")));
    string(&b, "tool_group", attr(c, TG_F_GROUP, lit("")));
    size_t before_amount = b.n;
    integer(&b, "amount_bits", bits);
    size_t after_amount = b.n;
    string(&b, "amount_parse_status", lit(amount && amount->flags & TG_V_BAD_AMOUNT ? "invalid_fail_closed" : "ok"));
    string(&b, "decision", lit(action_name(r->decision)));
    string(&b, "action_taken", lit(action_name(r->action)));
    string(&b, "decision_reason", why);
    string(&b, "mode", lit(unreadable ? "" : r->mode ? "shadow" : "enforcement"));
    integer(&b, "policies_matched", r->policies);
    integer(&b, "rules_evaluated", r->rules);
    integer(&b, "rules_triggered", r->triggered);
    key(&b, "rule_results");
    results(&b, p, r, false);
    key(&b, "applied_rule_results");
    results(&b, p, r, true);
    key(&b, "primary_citation");
    citation(&b, p, r, r->primary);
    key(&b, "applied_primary_citation");
    citation(&b, p, r, r->applied_primary);
    uint32_t i = r->action == TG_ACT_SHADOW ? r->primary : r->applied_primary;
    string(&b, "suggested_response",
           i == TG_NONE || r->decision == TG_ALLOW ? lit("") : txt(p, RULE(p, r->rule[i].rule).response));
    key(&b, "is_near_miss");
    add(&b, r->near_miss ? "true" : "false");
    add(&b, ",\"escalated_to\":\"\",\"trace_hash\":\"");
    size_t hash_at = b.n;
    byte(&b, '"');
    string(&b, "previous_trace_hash", lit(prev));
    add(&b, ",\"signed_by\":\"\"");
    size_t before_time = b.n;
    integer(&b, "evaluation_duration_micros", us);
    size_t after_time = b.n;
    add(&b, ",\"deep_eval\":null");
    string(&b, "engine_version", txt(p, s->engine));
    string(&b, "policy_set_hash", txt(p, s->policy_hash));
    add(&b, ",\"schema_version\":\"v2\"}");
    if (b.n > b.cap) return "too large for the audit log";
    char hash[65], num[40];
    hex_hash(view(b), hash);
    buf line = {data + LOG_MAX + 4, 0, LOG_MAX + 2};
    if (sep) byte(&line, '\n');
#define COPY(lo, hi) put(&line, (str){(uint8_t *)data + (lo), (uint32_t)((hi) - (lo))})
    COPY(0, before_amount);
    key(&line, "amount");
    tg_number_text(d, num);
    add(&line, num);
    COPY(after_amount, hash_at);
    add(&line, "sha256:");
    add(&line, hash);
    COPY(hash_at, before_time);
    key(&line, "evaluation_duration_ms");
    sprintf(num, "%llu.%03u", (unsigned long long)(us / 1000), (unsigned)(us % 1000));
    add(&line, num);
    COPY(after_time, b.n);
    byte(&line, '\n');
    if (line.n > LOG_MAX + 1u + sep) return "too large for the audit log";
    return os_append(log, view(line)) ? NULL : "cannot write the audit log";
}
const char *write_log(tg_call *c, const tg_result *r, str reason, uint64_t us, bool unreadable) {
    journal log;
    const tg_policy *p = c->policy;
    if (!os_begin(&log, tg_str(p, SET(p).log_path))) return "cannot open or lock the audit log";
    char *data = malloc(2 * LOG_MAX + 8);
    const char *problem = data ? record(log, data, c, r, reason, us, unreadable) : "no memory for the audit log";
    free(data);
    os_end(log);
    return problem;
}
