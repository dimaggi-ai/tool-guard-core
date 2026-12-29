#include "internal.h"

const char *tg_error_text(int err) {
    static const char *const msg[] = {
        "ok", "invalid rules file", "unknown agent", "invalid JSON call", "input size limit", "call limit"};
    return (unsigned)err < 6 ? msg[err] : "engine error";
}
const char *tg_str(const tg_policy *p, tg_text t) { return (const char *)txt(p, t).s; }
uint32_t tg_find_agent(const tg_policy *p, const char *name) {
    if (name) ITEMS(i, p, AGENTS) if (eq(txt(p, AT(p, AGENTS, tg_agent)[i].name), lit(name))) return i;
    return TG_NONE;
}

static bool within(tg_range r, uint32_t n) { return r.first <= n && r.count <= n - r.first; }
static bool text(const tg_policy *p, tg_text t) {
    return t.off < N(p, STRINGS) && t.len < N(p, STRINGS) - t.off && !tg_str(p, t)[t.len] &&
           ((uint8_t)*tg_str(p, t) & 192) != 128;
}
static bool plain(const tg_policy *p, tg_text t) { return text(p, t) && !memchr(tg_str(p, t), 0, t.len); }
static bool indexes(const tg_policy *p, tg_range r) {
    if (!within(r, N(p, INDEXES))) return false;
    EACH(i, r) if (IDX(p, i) >= N(p, FIELDS)) return false;
    return true;
}
static bool answer(const tg_policy *p, tg_answer a) {
    return text(p, a.head) && text(p, a.tail) && a.flags < 8 && a.exit_code <= 255;
}
// Keep the reduction separate from the early exits in table() so GCC can vectorize it.
static __attribute__((noinline)) bool states_valid(const uint16_t *next, unsigned count, unsigned n) {
    uint16_t largest = 0;
    for (unsigned i = 0; i < count; i++)
        if (next[i] > largest) largest = next[i];
    return largest < n;
}
static bool table(const tg_policy *p, const tg_table *t) {
    uint32_t n = t->states, k = t->stride;
    if (n < 2 || n > TG_MAX_STATES || t->start >= n || !t->classes || t->classes > k || k > 256 || (k & (k - 1)) ||
        (t->data & 1) || !within((tg_range){t->data, 256 + 2 * n * k}, N(p, DATA)) ||
        !within((tg_range){t->last, (n + 7) / 8}, N(p, DATA)))
        return false;
    const uint8_t *d = AT(p, DATA, uint8_t);
    if ((d[t->last] & 3) != 2) return false;
    for (unsigned i = 0; i < 256; i++)
        if (d[t->data + i] >= t->classes) return false;
    const uint16_t *next = (const uint16_t *)(d + t->data + 256);
    for (unsigned i = 0; i < t->classes; i++)
        if (next[i] || next[k + i] != 1) return false;
    return states_valid(next, n * k, n);
}
static bool program(tg_policy *p, const tg_prog *g) {
    uint32_t n = g->insts.count;
    if (n > TG_MAX_PROG || g->start >= n || g->anchored > 1 || !within(g->insts, N(p, INSTS))) return false;
    if (p->max_prog < n) p->max_prog = n;
    tg_range last = {0};
    EACH(i, g->insts) {
        const tg_inst *x = AT(p, INSTS, tg_inst) + i;
        switch (x->op) {
        case TG_I_RANGE:
            if (x->a > x->b || x->b > 0x10ffff || x->next >= n) return false;
            break;
        case TG_I_SET:
            if (!x->b || x->b > N(p, INDEXES) / 2 || x->a > N(p, INDEXES) - 2 * x->b || x->next >= n) return false;
            if (last.first == x->a && last.count == x->b) break;
            last = (tg_range){x->a, x->b};
            for (unsigned j = x->a; j < x->a + 2 * x->b; j += 2)
                if (IDX(p, j) > IDX(p, j + 1) || IDX(p, j + 1) > 0x10ffff || (j > x->a && IDX(p, j - 1) >= IDX(p, j)))
                    return false;
            break;
        case TG_I_SPLIT:
            if (x->a >= n || x->b >= n) return false;
            break;
        case TG_I_LOOK:
            if (!x->a || x->a > TG_LOOK_NOT_WORD || x->next >= n) return false;
            break;
        case TG_I_MATCH:
        case TG_I_FAIL: break;
        default: return false;
        }
    }
    return true;
}
static bool leaf(const tg_policy *p, const tg_leaf *l) {
    if (!text(p, l->detail) || l->field >= N(p, FIELDS) || (l->kind == TG_L_PATH ? l->flags & 128 : l->flags > 1)) return false;
    switch (l->kind) {
    case TG_L_SCAN: return l->a < N(p, SCANS) && AT(p, SCANS, tg_scan)[l->a].field == l->field;
    case TG_L_CMP:
    case TG_L_CMP_FIELD:
        return l->a < (l->kind == TG_L_CMP ? N(p, CONSTS) : N(p, FIELDS)) && l->b >= TG_EQ && l->b <= TG_LE;
    case TG_L_PATH: return l->flags >> TG_LF_OPEN_SHIFT <= l->b && within((tg_range){l->a, l->b}, N(p, CONSTS));
    case TG_L_IN: return within((tg_range){l->a, l->b}, N(p, CONSTS));
    case TG_L_TYPE: return l->a < 64;
    case TG_L_COUNT:
    case TG_L_SIZE:
    case TG_L_EXISTS: return true;
    case TG_L_PLUGIN: return l->a < N(p, PLUGINS) && !l->flags;
    default: return false;
    }
}
static bool rules(const tg_policy *p) {
    uint32_t r = 0, s = 0;
    bool normal = false;
    ITEMS(i, p, POLICIES) {
        const tg_policy_rec *a = AT(p, POLICIES, tg_policy_rec) + i;
        if (!text(p, a->id) || !text(p, a->name) || a->mode > 1 || a->flags > 1 || (normal && a->flags) ||
            !within(a->tools, N(p, CONSTS)) || !within(a->groups, N(p, CONSTS)) || !within(a->orgs, N(p, CONSTS)) ||
            !within(a->agents, N(p, CONSTS)) || !within(a->rules, N(p, RULES)) || !within(a->scans, N(p, SCANS)))
            return false;
        normal = !a->flags;
        EACH(j, a->scans) {
            const tg_scan *x = AT(p, SCANS, tg_scan) + j;
            if (j != s++ || x->field >= N(p, FIELDS) || x->kind > 1 || x->index >= (x->kind ? N(p, PROGS) : N(p, TABLES)) ||
                (j > a->scans.first && x[-1].field > x->field))
                return false;
        }
        EACH(j, a->rules) {
            const tg_rule_rec *b = &RULE(p, j);
            if (j != r++ || b->policy != i || !b->effect || b->effect > TG_DENY || !text(p, b->id) || !text(p, b->name) ||
                !text(p, b->excerpt) || !text(p, b->response) || !text(p, b->log_head) || !text(p, b->log_mid) ||
                !text(p, b->log_citation) || !b->code.count || !within(b->code, N(p, CODE)))
                return false;
            EACH(k, b->code) {
                const tg_step *x = AT(p, CODE, tg_step) + k;
                if (k == b->code.first && x->op > TG_OP_LEAF) return false;
                if (x->op >= TG_OP_JF && x->arg >= b->code.first + b->code.count - k) return false;
                if (x->op == TG_OP_LEAF) {
                    const tg_leaf *l = AT(p, LEAVES, tg_leaf) + x->arg;
                    // Until the next assignment the plug-in result has only two possible paths.
                    if (l->kind == TG_L_PLUGIN) for (unsigned op = TG_OP_JF; op <= TG_OP_JT; op++) {
                        for (unsigned t = k + 1; t < b->code.first + b->code.count; t++) {
                            const tg_step *y = AT(p, CODE, tg_step) + t;
                            if (y->op <= TG_OP_LEAF) break;
                            if (y->op == TG_OP_NOT) return false;
                            if (y->op == op) t += y->arg;
                        }
                    }
                    if (l->kind == TG_L_SCAN && l->a - a->scans.first >= a->scans.count) return false;
                }
            }
        }
    }
    return r == N(p, RULES) && s == N(p, SCANS);
}
static bool records(tg_policy *p) {
    if (!valid_utf8((str){AT(p, STRINGS, uint8_t), N(p, STRINGS)})) return false;
    const tg_settings *s = &SET(p);
    if (!text(p, s->engine) || !text(p, s->policy_hash) || !plain(p, s->log_path) || s->flags > 15 || s->caller_mode > 1 ||
        s->time_ms > 20000 || (s->on_unreadable != TG_ALLOW && s->on_unreadable != TG_ASK && s->on_unreadable != TG_DENY))
        return false;
    ITEMS(i, p, FIELDS) {
        const tg_field *f = AT(p, FIELDS, tg_field) + i;
        if (!text(p, f->name) || f->transform > TG_X_WHOLE || (f->transform == TG_X_JOIN && f->arg > 127) ||
            ((f->transform == TG_X_WRITES || f->transform == TG_X_MARKED) && f->arg >= N(p, CONSTS)) ||
            (f->dflt != TG_NONE && f->dflt >= N(p, CONSTS)))
            return false;
    }
    uint8_t linked[(TG_MAX_NODES + 7) / 8];
    memset(linked, 0, (N(p, NODES) + 7) / 8);
    ITEMS(i, p, NODES) {
        const tg_node *n = AT(p, NODES, tg_node) + i;
        if (!text(p, n->key) || (n->flags & 247) > 5 || (n->flags >> TG_N_TYPES) > 63 || !indexes(p, n->fields) ||
            ((n->flags & TG_N_MERGE) && !(n->flags >> TG_N_TYPES & TG_T_OBJECT))) return false;
        for (unsigned k = 0; k < 2; k++) {
            unsigned j = k ? n->child : n->next;
            if (j == TG_NONE) continue;
            if (j <= i || j >= N(p, NODES) || (linked[j / 8] & (1u << (j % 8)))) return false;
            linked[j / 8] |= 1u << (j % 8);
        }
    }
    ITEMS(i, p, CONSTS) {
        const tg_const *k = &CONSTANT(p, i);
        if (!text(p, k->text) || k->is_num > 1 || !k->type || k->type > 32 || (k->type & (k->type - 1))) return false;
    }
    ITEMS(i, p, PLUGINS) {
        const tg_plugin *g = AT(p, PLUGINS, tg_plugin) + i;
        if (!plain(p, g->path) || !g->path.len || !plain(p, g->name) || !plain(p, g->sha256) || g->sha256.len != 64 ||
            strspn(tg_str(p, g->sha256), "0123456789ABCDEFabcdef") != 64 || !text(p, g->settings) ||
            !json_object(txt(p, g->settings), NULL, NULL) || !indexes(p, g->fields) || !within(g->env, N(p, CONSTS)) ||
            g->env.count > TG_MAX_ENV || !g->time_ms || !g->max_output)
            return false;
        EACH(k, g->env) {
            tg_text name = CONSTANT(p, k).text;
            if (!name.len || !plain(p, name) || strchr(tg_str(p, name), '=')) return false;
        }
    }
    ITEMS(i, p, TOOLS) {
        const tg_tool *a = AT(p, TOOLS, tg_tool) + i;
        if (!text(p, a->native) || !text(p, a->tool) || !text(p, a->group)) return false;
    }
    ITEMS(i, p, AGENTS) {
        const tg_agent *a = AT(p, AGENTS, tg_agent) + i;
        if (!plain(p, a->name) || !text(p, a->agent_id) || !text(p, a->session_id) || !text(p, a->org_id) ||
            !text(p, a->default_tool) || !text(p, a->default_group) || !within(a->tools, N(p, TOOLS)) ||
            a->root >= N(p, NODES) || a->flags > 1 || !answer(p, a->allow) || !answer(p, a->ask) || !answer(p, a->deny) ||
            tg_find_agent(p, tg_str(p, a->name)) != i)
            return false;
    }
    ITEMS(i, p, CODE) {
        const tg_step *x = AT(p, CODE, tg_step) + i;
        if (!x->op || x->op > TG_OP_JT || (x->op == TG_OP_LEAF && x->arg >= N(p, LEAVES)) ||
            (x->op >= TG_OP_JF && x->arg >= N(p, CODE) - i))
            return false;
    }
    ITEMS(i, p, INSTS) if (AT(p, INSTS, tg_inst)[i].op - 1u >= TG_I_SET) return false;
    ITEMS(i, p, LEAVES) if (!leaf(p, AT(p, LEAVES, tg_leaf) + i)) return false;
    ITEMS(i, p, TABLES) if (!table(p, AT(p, TABLES, tg_table) + i)) return false;
    ITEMS(i, p, PROGS) if (!program(p, AT(p, PROGS, tg_prog) + i)) return false;
    return rules(p);
}

int tg_open(tg_policy *p, const void *bytes, size_t len) {
    static const unsigned width[TG_S_COUNT] = {1, 1, sizeof(tg_settings), sizeof(tg_policy_rec), sizeof(tg_rule_rec),
                                               sizeof(tg_step), sizeof(tg_leaf), sizeof(tg_field), sizeof(tg_node),
                                               sizeof(tg_const), sizeof(uint32_t), sizeof(tg_scan), sizeof(tg_table),
                                               sizeof(tg_prog), sizeof(tg_inst), sizeof(tg_plugin), sizeof(tg_tool),
                                               sizeof(tg_agent)};
    static const unsigned limit[] = {TG_MAX_FILE,     TG_MAX_FILE,    1,
                                     TG_MAX_POLICIES, TG_MAX_RULES,   TG_MAX_CODE,
                                     TG_MAX_LEAVES,   TG_MAX_FIELDS,  TG_MAX_NODES,
                                     TG_MAX_CONSTS,   TG_MAX_INDEXES, TG_MAX_SCANS,
                                     TG_MAX_SCANS,    TG_MAX_SCANS,   TG_MAX_INSTS,
                                     TG_MAX_PLUGINS,  TG_MAX_TOOLS,   TG_MAX_AGENTS};
    if (!p || !bytes || ((uintptr_t)bytes & 7) || len < sizeof(tg_header) || len > TG_MAX_FILE || (len & 3))
        return TG_E_FILE;
    const tg_header *h = bytes;
    if (h->magic != TG_MAGIC || h->format != TG_FORMAT || h->total_size != len || h->flags) return TG_E_FILE;
    tg_policy q = {.base = bytes, .size = (uint32_t)len};
    for (unsigned i = 0; i < TG_S_COUNT; i++) {
        uint32_t off = h->section[i].off, n = h->section[i].count;
        if (n > limit[i] || (off & 3) || off > len || (n && off < sizeof(*h)) || n > (len - off) / width[i])
            return TG_E_FILE;
        for (unsigned j = 0; j < i; j++)
            if (n && q.count[j] && off < h->section[j].off + q.count[j] * width[j] &&
                h->section[j].off < off + n * width[i])
                return TG_E_FILE;
        q.sec[i] = q.base + off;
        q.count[i] = n;
    }
    if (!N(&q, SETTINGS) || N(&q, FIELDS) < TG_F_COUNT || !N(&q, AGENTS) ||
        tg_checksum((const uint8_t *)(h + 1), (uint32_t)(len - sizeof(*h))) !=
            (h->checksum[0] | (uint64_t)h->checksum[1] << 32) ||
        !records(&q) || tg_find_agent(&q, "envelope") != 0)
        return TG_E_FILE;
    ITEMS(i, &q, TOOLS) q.tool_keys[i] = tool_key(txt(&q, AT(&q, TOOLS, tg_tool)[i].native));
    *p = q;
    return TG_OK;
}
