#include "internal.h"

static bool word(unsigned c) { return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z') || c == '_'; }
static bool look(unsigned k, str s, uint32_t i) {
    switch (k) {
    case TG_LOOK_START: return !i;
    case TG_LOOK_END: return i == s.n;
    case TG_LOOK_LINE_START: return !i || s.s[i - 1] == '\n';
    case TG_LOOK_LINE_END: return i == s.n || s.s[i] == '\n';
    default: return ((i && word(s.s[i - 1])) != (i < s.n && word(s.s[i]))) == (k == TG_LOOK_WORD);
    }
}
static bool member(const tg_policy *p, const tg_inst *x, uint32_t ch) {
    if (x->op == TG_I_RANGE) return ch >= x->a && ch <= x->b;
    unsigned lo = 0, hi = x->b;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2, j = x->a + 2 * mid;
        if (ch < IDX(p, j)) hi = mid;
        else if (ch > IDX(p, j + 1)) lo = mid + 1;
        else return true;
    }
    return false;
}
static bool run(const tg_policy *p, const tg_prog *g, str s, uint32_t *work, uint32_t *seen) {
    const tg_inst *code = AT(p, INSTS, tg_inst) + g->insts.first;
    uint32_t *now = seen - g->insts.count, *next = now - g->insts.count;
    str rest = s;
    const tg_inst *start = code + g->start;
    uint32_t m = 0, skipped = 0;
    if (++*work > TG_MAX_WORK) return false; // the start
    for (;;) {
        uint32_t i = s.n - rest.n, n = 0, stamp = *work + 1;
        int x = rest.n ? take(&rest) : 0x110000;
        unsigned ch = x < 0 ? 0xfffd : (unsigned)x;
        // Every nonempty row consumes work, so its stamp is unique across scans.
#define PUSH(pc) do { if (seen[pc] != stamp) { seen[pc] = stamp; now[n++] = (pc); } } while (0)
        for (unsigned j = 0; j < m; j++) PUSH(next[j]);
        if (!i || !g->anchored) {
            if (!n && start->op == TG_I_RANGE && !member(p, start, ch)) {
                if (!(skipped++ & 3) && ++*work > TG_MAX_WORK) return false; // four skipped characters take the time of one step
                if (!rest.n || g->anchored) return false;
                continue;
            }
            PUSH(g->start);
        }
        m = 0;
        for (unsigned j = 0; j < n; j++) {
            const tg_inst *x = code + now[j];
            if (++*work > TG_MAX_WORK) return false;
            switch (x->op) {
            case TG_I_RANGE:
            case TG_I_SET:
                if (member(p, x, ch)) next[m++] = x->next;
                break;
            case TG_I_SPLIT:
                PUSH(x->a);
                PUSH(x->b);
                break;
            case TG_I_LOOK:
                if (look(x->a, s, i)) PUSH(x->next);
                break;
            case TG_I_MATCH: return true;
            }
        }
#undef PUSH
        if (i == s.n || (!m && g->anchored)) return false;
    }
}
#define STEP(d, k, s, x) ((const uint16_t *)((d) + 256))[((s) << (k)) + (d)[x]]
static bool final(const uint8_t *data, const tg_table *t, unsigned state) {
    return (data[t->last + (state >> 3)] >> (state & 7)) & 1;
}
bool scan(const tg_policy *p, const tg_scan *x, str s, uint32_t *work, uint32_t *seen) {
    if (x->kind) return run(p, AT(p, PROGS, tg_prog) + x->index, s, work, seen);
    const tg_table *t = AT(p, TABLES, tg_table) + x->index;
    const uint8_t *data = AT(p, DATA, uint8_t), *d = data + t->data;
    unsigned state = t->start, k = __builtin_ctz(t->stride);
    for (unsigned i = 0; i < s.n && state > 1; i++) state = STEP(d, k, state, s.s[i]);
    return final(data, t, state);
}
// Independent transition chains can advance on the same processor cycle.
void tables(const tg_policy *p, const tg_scan *x, str s, uint8_t *hit, bool fifth) {
    const uint8_t *data = AT(p, DATA, uint8_t);
#define INIT(i)                                                                                                            \
    const tg_table *t##i = AT(p, TABLES, tg_table) + x[i].index;                                                           \
    const uint8_t *d##i = data + t##i->data;                                                                               \
    unsigned k##i = __builtin_ctz(t##i->stride), v##i = t##i->start
    INIT(0);
    INIT(1);
    INIT(2);
    INIT(3);
    if (fifth) {
        INIT(4);
        for (unsigned j = 0; j < s.n; j++) {
            if (!(j & 15) && (v0 | v1 | v2 | v3 | v4) <= 1) break;
            unsigned c = s.s[j];
            v0 = STEP(d0, k0, v0, c);
            v1 = STEP(d1, k1, v1, c);
            v2 = STEP(d2, k2, v2, c);
            v3 = STEP(d3, k3, v3, c);
            v4 = STEP(d4, k4, v4, c);
        }
        hit[4] = 1 + final(data, t4, v4);
    } else
        for (unsigned j = 0; j < s.n; j++) {
            if (!(j & 15) && (v0 | v1 | v2 | v3) <= 1) break;
            unsigned c = s.s[j];
            v0 = STEP(d0, k0, v0, c);
            v1 = STEP(d1, k1, v1, c);
            v2 = STEP(d2, k2, v2, c);
            v3 = STEP(d3, k3, v3, c);
        }
    hit[0] = 1 + final(data, t0, v0);
    hit[1] = 1 + final(data, t1, v1);
    hit[2] = 1 + final(data, t2, v2);
    hit[3] = 1 + final(data, t3, v3);
}
