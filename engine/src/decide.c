#include "internal.h"
#include <math.h>
#include <stddef.h>

typedef struct {
    tg_call *c;
    const tg_host *h;
    const char *error;
    uint32_t work, stop;
    bool again, unordered;
    uint8_t *hits;
    str *flat_text;
    uint32_t *seen;
    struct {
        unsigned result;
        str detail;
    } plugin[];
} eval;

static bool contains(tg_call *c, tg_range list, unsigned f) {
    const tg_policy *p = c->policy;
    str s = string_of(first(c, f));
    if (f == TG_F_GROUP && !s.n) return false;
    EACH(i, list) {
        str k = txt(p, CONSTANT(p, i).text);
        if (eq(s, k) || (f == TG_F_TOOL && equal_fold(s, k))) return true;
    }
    return false;
}
static bool scope(tg_call *c, const tg_policy_rec *a) {
    return (!a->orgs.count || contains(c, a->orgs, TG_F_ORG)) && (!a->agents.count || contains(c, a->agents, TG_F_AGENT)) &&
           ((!a->tools.count && !a->groups.count) || contains(c, a->tools, TG_F_TOOL) ||
            contains(c, a->groups, TG_F_GROUP));
}
static str value(eval *e, tg_value *v) {
    bool complex = v->type >= TG_T_LIST || v->flags == TG_V_JOINED;
    if (!complex && v->text) return string_of(v);
    if (complex) e->again = true;
    if (e->flat_text && complex && e->flat_text[v - e->c->values].s) return e->flat_text[v - e->c->values];
    str s;
    s.s = tg_text_of(e->c, v, e->flat_text != NULL, &s.n);
    if (!s.s) {
        e->error = "value arena limit";
        return lit("");
    }
    if (e->flat_text && complex) e->flat_text[v - e->c->values] = s;
    return s;
}
static bool numeric(tg_value *x, str s, double *d) {
    if (x->type == TG_T_NUMBER) {
        *d = x->num;
        return !(x->flags & TG_V_BAD_NUMBER);
    }
    return x->type == TG_T_TEXT && tg_parse_number(s.s, s.n, d);
}
// NaN and the infinities have no place in an order: condition() decides such a comparison. Equality still takes them.
static bool compare(eval *e, tg_value *v, str s, tg_value *w, str t, unsigned op) {
    double a, b;
    bool numbers = numeric(v, s, &a) && numeric(w, t, &b);
    if (op > TG_NE && !(numbers && isfinite(a) && isfinite(b))) return e->unordered = true;
    if (!numbers) return eq(s, t) == (op == TG_EQ);
    switch (op) {
    case TG_EQ: return a == b;
    case TG_NE: return a != b;
    case TG_GT: return a > b;
    case TG_GE: return !(a < b);
    case TG_LT: return a < b;
    default: return !(a > b);
    }
}
static bool test(eval *e, const tg_leaf *l, tg_value *v) {
    tg_call *c = e->c;
    const tg_policy *p = c->policy;
    if (l->kind == TG_L_EXISTS) return true;
    if (l->kind == TG_L_TYPE) return v->type & l->a;
    if (l->kind == TG_L_PATH && v->type != TG_T_TEXT) return !(l->flags & TG_LF_ABS_ONLY);
    if (l->kind == TG_L_SCAN && c->count[l->field] == 1 && e->hits[l->a]) return e->hits[l->a] == 2;
    str s = value(e, v);
    if (e->error) return false;
    switch (l->kind) {
    case TG_L_SIZE: return s.n > l->a;
    case TG_L_PATH: return path_match(c, e->h, l, s, &e->error);
    case TG_L_SCAN: {
        const tg_scan *x = AT(p, SCANS, tg_scan) + l->a;
        bool one = c->count[l->field] == 1;
        if (v->flags == TG_V_BYTES) s = (str){v->raw, v->raw_len};
        if (one && l->a + 4 <= e->stop && !(x[0].kind | x[1].kind | x[2].kind | x[3].kind) && x[3].field == x->field) {
            bool fifth = l->a + 5 == e->stop && !x[4].kind && x[4].field == x->field;
            tables(p, x, s, e->hits + l->a, fifth);
            // A second group can reuse this field without another lookup.
            // Scans are sorted by field and stay inside the current policy.
            if (l->a + 8 <= e->stop && x[7].field == x->field && !(x[4].kind | x[5].kind | x[6].kind | x[7].kind)) {
                bool ninth = l->a + 9 == e->stop && !x[8].kind && x[8].field == x->field;
                tables(p, x + 4, s, e->hits + l->a + 4, ninth);
            }
            return e->hits[l->a] == 2;
        }
        bool hit = scan(p, x, s, &e->work, e->seen);
        if (e->work > TG_MAX_WORK) e->error = "pattern work limit";
        if (one) e->hits[l->a] = 1 + hit;
        return hit;
    }
    case TG_L_CMP_FIELD: {
        tg_value *other = first(c, l->a);
        return other && compare(e, v, s, other, value(e, other), l->b);
    }
    default:
        for (unsigned i = 0; i < (l->kind == TG_L_IN ? l->b : 1); i++) {
            const tg_const *k = &CONSTANT(p, l->a + i);
            tg_value w = literal(txt(p, k->text));
            w.type = k->is_num ? TG_T_NUMBER : k->type;
            w.num = number(k);
            if (compare(e, v, s, &w, string_of(&w), l->kind == TG_L_IN ? TG_EQ : l->b)) return true;
        }
        return false;
    }
}
static void current_folder(eval *e) {
    tg_call *c = e->c;
    if (c->count[TG_F_CWD] || !e->h || !e->h->cwd) return;
    buf b = space(c);
    b.n = e->h->cwd(e->h->user, b.s, b.cap);
    if (!b.n && b.cap) return;
    tg_value v = literal(view(b));
    if (b.n >= b.cap || c->used_values == TG_MAX_VALUES || b.n > UINT32_MAX || !save(c, b) || !for_patterns(c, &v)) {
        e->error = "current folder limit";
        return;
    }
    c->count[TG_F_CWD] = 1;
    c->first[TG_F_CWD] = c->last[TG_F_CWD] = c->used_values;
    c->values[c->used_values++] = v;
}
static bool leaf(eval *e, const tg_leaf *l, str *detail) {
    tg_call *c = e->c;
    if (l->field == TG_F_CWD || (l->kind == TG_L_CMP_FIELD && l->a == TG_F_CWD)) current_folder(e);
    *detail = txt(c->policy, l->detail);
    if (l->kind == TG_L_PLUGIN) {
        unsigned i = l->a;
        if (!e->plugin[i].result) {
            const tg_plugin *g = AT(c->policy, PLUGINS, tg_plugin) + i;
            EACH(k, g->fields) if (IDX(c->policy, k) == TG_F_CWD) current_folder(e);
            if (e->error) return false;
            size_t n = 0;
            const char *d = NULL;
            int hit = e->h && e->h->plugin ? e->h->plugin(e->h->user, c->policy, i, c, &d, &n) : -1;
            if (n > UINT32_MAX) e->error = "plug-in detail limit";
            if (hit != 0 && hit != 1 && !d) d = "plug-in failed", n = strlen(d);
            e->plugin[i].result = 1 + (hit != 0);
            if (d) e->plugin[i].detail = (str){(const uint8_t *)d, (uint32_t)n};
        }
        if (e->plugin[i].detail.s) *detail = e->plugin[i].detail;
        return e->plugin[i].result == 2;
    }
    bool invert = l->flags & TG_LF_NOT_EACH;
    if (l->kind == TG_L_COUNT) return (c->count[l->field] > l->a) != invert;
    if (l->kind == TG_L_CMP_FIELD && !c->count[l->a]) return false;
    // An order sees every value: one that cannot be compared counts more than one that fits.
    bool order = (l->kind == TG_L_CMP || l->kind == TG_L_CMP_FIELD) && l->b > TG_NE, hit = false;
    for (unsigned i = c->first[l->field]; i != TG_NONE && !e->error && !e->unordered && (!hit || order); i = c->values[i].next)
        hit |= test(e, l, c->values + i) != invert;
    return hit;
}
// Is the value of step k inverted on its way to the end? A jump leads behind its AND or OR, where the next NOT applies.
static bool negated(const tg_policy *p, uint32_t k, uint32_t end) {
    bool v = false;
    while (++k < end) {
        const tg_step *x = AT(p, CODE, tg_step) + k;
        if (x->op <= TG_OP_LEAF) break;
        if (x->op == TG_OP_NOT) v = !v;
        else k += x->arg;
    }
    return v;
}
static bool condition(eval *e, tg_range code, str *d) {
    const tg_policy *p = e->c->policy;
    bool v = false;
    EACH(i, code) {
        const tg_step *x = AT(p, CODE, tg_step) + i;
        switch (x->op) {
        case TG_OP_TRUE: v = true; break;
        case TG_OP_FALSE: v = false; break;
        case TG_OP_LEAF:
            if (AT(p, LEAVES, tg_leaf)[x->arg].kind == TG_L_SCAN) {
                const tg_leaf *l = AT(p, LEAVES, tg_leaf) + x->arg;
                if (e->hits[l->a]) {
                    v = (e->hits[l->a] == 2) != (l->flags & TG_LF_NOT_EACH);
                    *d = v ? txt(p, l->detail) : (str){0};
                    break;
                }
            }
            v = leaf(e, AT(p, LEAVES, tg_leaf) + x->arg, d);
            if (e->error) return false;
            if (e->unordered) {
                // The answer that lets the rule match, also under NOT.
                e->unordered = false;
                v = !negated(p, i, code.first + code.count);
            }
            if (!v) *d = (str){0};
            break;
        case TG_OP_NOT: v = !v; break;
        default:
            if (v == (x->op == TG_OP_JT)) i += x->arg;
            break;
        }
    }
    return v;
}
static void init(tg_result *r) {
    memset(r, 0, offsetof(tg_result, rule));
    r->primary = r->applied_primary = TG_NONE;
    r->decision = r->action = TG_ALLOW;
}
static void decide(eval *e, unsigned mode, tg_result *r) {
    const tg_policy *p = e->c->policy;
    init(r);
    bool shadow = false;
    memset(e->hits, 0, N(p, SCANS));
    ITEMS(i, p, POLICIES) {
        const tg_policy_rec *a = AT(p, POLICIES, tg_policy_rec) + i;
        if (!scope(e->c, a)) continue;
        bool enforce = a->flags & TG_POL_SYSTEM || a->mode == TG_ENFORCE;
        r->policies++;
        r->rules += a->rules.count;
        e->stop = a->scans.first + a->scans.count;
        EACH(j, a->rules) {
            const tg_rule_rec *b = &RULE(p, j);
            str d = {0};
            bool hit = condition(e, b->code, &d);
            if (e->error) return;
            if (!hit) d = (str){0};
            unsigned k = r->count++;
            r->rule[k] = (tg_rule_result){j, hit, hit && enforce, (const char *)d.s, d.n};
            if (!hit) continue;
            r->triggered++;
            if (b->effect > r->decision || r->primary == TG_NONE) {
                r->decision = b->effect;
                r->primary = k;
            }
            if (!enforce) {
                shadow = true;
                if (b->effect >= TG_ASK) r->near_miss = true;
            } else if (b->effect > r->action || r->applied_primary == TG_NONE) {
                r->action = b->effect;
                r->applied_primary = k;
            }
        }
    }
    if (r->action == TG_ALLOW) {
        r->mode = mode <= TG_SHADOW && (mode == TG_SHADOW || shadow);
        r->action = r->mode && r->decision >= TG_ASK ? TG_ACT_SHADOW : r->decision;
        if (r->action >= TG_FLAG && r->action <= TG_DENY) {
            r->applied_primary = r->primary;
            for (unsigned k = 0; k < r->count; k++) r->rule[k].applied = r->rule[k].matched;
        }
    }
}
// What is done with the call counts first, then what the rules said.
static unsigned rank(const tg_result *r) {
    return (r->action == TG_ASK || r->action == TG_DENY ? 8 * r->action : 0) + r->decision;
}
void tg_decide(const tg_policy *p, tg_call *c, const tg_host *h, uint32_t mode, tg_result *r) {
    size_t size = c->arena_size;
    size_t bytes = N(p, RULES) * sizeof *r->rule, pad = -(uintptr_t)(c->arena + c->arena_used) % _Alignof(tg_rule_result);
    eval *e;
    size_t meta = sizeof *e + N(p, PLUGINS) * sizeof *e->plugin;
    e = scratch(c, meta);
    unsigned n = p->max_prog;
    uint32_t *rows = scratch(c, 3 * n * sizeof *rows + N(p, SCANS));
    if (e && rows && bytes + pad <= c->arena_size - c->arena_used) {
        r->rule = (tg_rule_result *)(void *)(c->arena + c->arena_used + pad);
        c->arena_used += bytes + pad;
        memset(e, 0, sizeof *e);
        if (N(p, PLUGINS)) memset(e->plugin, 0, N(p, PLUGINS) * sizeof *e->plugin);
        e->c = c;
        e->h = h;
        // Two rows, one shared array of marks, then one byte per scan.
        e->seen = rows + 2 * n;
        e->hits = (uint8_t *)(rows + 3 * n);
        if (n) memset(e->seen, 0, n * sizeof *rows);
        decide(e, mode, r);
        if (!e->error && e->again) {
            tg_result second = {.rule = scratch(c, bytes)};
            size_t flat = c->used_values * sizeof *e->flat_text;
            if (!second.rule || !(e->flat_text = scratch(c, flat))) e->error = "decision arena limit";
            else {
                memset(e->flat_text, 0, flat);
                decide(e, mode, &second);
                if (!e->error && rank(&second) > rank(r)) {
                    memcpy(r, &second, offsetof(tg_result, rule));
                    memcpy(r->rule, second.rule, second.count * sizeof *second.rule);
                }
            }
        }
    } else e = NULL;
    c->arena_size = size;
    if (!e || e->error) {
        r->rule = NULL;
        init(r);
        r->blocked = e ? e->error : "decision arena limit";
        r->decision = r->action = TG_DENY;
    }
}
