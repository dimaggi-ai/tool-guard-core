#include "internal.h"
#if defined(__SSE2__)
#include <emmintrin.h>
#endif

typedef struct {
    const uint8_t *start;
    uint32_t lo, hi, from, to, id;
    tg_value *capture;
} frame;
typedef struct {
    uint32_t parent, lo, hi, id;
    bool object;
} seen;
_Static_assert(TG_MAX_NODES <= UINT16_MAX && TG_MAX_FIELDS <= UINT16_MAX, "reader uses 16-bit indexes");
typedef struct {
    tg_call *call;
    uint16_t *active, field[TG_MAX_VALUES], owner[TG_MAX_VALUES], *parent;
    const uint8_t *base;
    seen old[];
} reader;

static const uint8_t *skip(const uint8_t *p, const uint8_t *end) {
    while (p < end && *p <= 32 && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
    return p;
}
static bool digit(unsigned x) { return x >= '0' && x <= '9'; }
static inline const uint8_t *plain_run(const uint8_t *p, const uint8_t *end) {
    // Stop before a quote, escape, control, or non-ASCII byte.
#if defined(__SSE2__)
    while (end - p >= 16) {
        __m128i v = _mm_loadu_si128((const __m128i *)(const void *)p);
        // Signed comparison also stops at every byte with the high bit set.
        __m128i special = _mm_or_si128(_mm_cmpeq_epi8(v, _mm_set1_epi8('"')), _mm_cmpeq_epi8(v, _mm_set1_epi8('\\')));
        unsigned mask = (unsigned)_mm_movemask_epi8(_mm_or_si128(special, _mm_cmplt_epi8(v, _mm_set1_epi8(32))));
        if (mask) return p + __builtin_ctz(mask);
        p += 16;
    }
#else
    const uint64_t one = UINT64_C(0x0101010101010101), top = one * 128;
    while (end - p >= 8) {
        uint64_t v;
        memcpy(&v, p, 8);
        uint64_t quote = v ^ (one * 34), slash = v ^ (one * 92);
        if ((v | (v - one * 32) | ((quote - one) & ~quote) | ((slash - one) & ~slash)) & top) break;
        p += 8;
    }
#endif
    return p;
}
static inline __attribute__((always_inline)) const uint8_t *token(const uint8_t *p, const uint8_t *end, uint8_t *type,
                                                                  bool *simple) {
    if (p == end) return NULL;
    unsigned x = *p++;
    if (x == '"') {
        *type = TG_T_TEXT;
        p = plain_run(p, end);
        while (p < end) {
            x = *p++;
            if (x == '"') return p;
            if (x < 32) return NULL;
            if (x >= 128) *simple = false;
            if (x != '\\') continue;
            *simple = false;
            if (p == end || !*p || !strchr("\"\\/bfnrtu", *p)) return NULL;
            if (*p++ == 'u')
                for (int i = 0; i < 4; i++, p++)
                    if (p == end || (!digit(*p) && ((*p | 32) < 'a' || (*p | 32) > 'f'))) return NULL;
            p = plain_run(p, end);
        }
        return NULL;
    }
    if (x == '{' || x == '[') {
        *type = x == '{' ? TG_T_OBJECT : TG_T_LIST;
        return p;
    }
    if (x == 't' || x == 'f' || x == 'n') {
        *type = x == 'n' ? TG_T_NULL : TG_T_BOOL;
        unsigned n = x == 'f' ? 4 : 3;
        return (unsigned)(end - p) >= n && !memcmp(p, x == 'f' ? "alse" : x == 'n' ? "ull" : "rue", n) ? p + n : NULL;
    }
    *type = TG_T_NUMBER;
    if (x == '-') {
        if (p == end) return NULL;
        x = *p++;
    }
    if (!digit(x)) return NULL;
    if (x != '0')
        while (p < end && digit(*p)) p++;
    if (p < end && *p == '.') {
        if (++p == end || !digit(*p)) return NULL;
        while (p < end && digit(*p)) p++;
    }
    if (p < end && (*p | 32) == 'e') {
        p++;
        if (p < end && (*p == '+' || *p == '-')) p++;
        if (p == end || !digit(*p)) return NULL;
        while (p < end && digit(*p)) p++;
    }
    return p;
}

// A field that is a whole number: its text has all digits, never an exponent.
static bool whole(tg_value *v) {
    static const char most[] = "9223372036854775807", least[] = "9223372036854775808";
    bool minus = *v->raw == '-', zero = minus && v->raw[1] == '0';
    uint32_t n = v->raw_len - minus;
    for (uint32_t i = 0; i < n; i++)
        if (v->raw[minus + i] < '0' || v->raw[minus + i] > '9') return false;
    v->text = v->raw + zero;
    v->text_len = v->raw_len - zero;
    return n < 19 || (n == 19 && memcmp(v->raw + minus, minus ? least : most, 19) <= 0);
}
static int collect(reader *r, frame *f, str key, bool initial, tg_value v) {
    tg_call *c = r->call;
    const tg_policy *p = c->policy;
    const tg_node *nodes = AT(p, NODES, tg_node);
    f->lo = f->hi = 0;
    f->id = 1 + (uint32_t)(v.raw - r->base);
    if (v.raw == r->base) {
        r->active[f->hi++] = c->agent->root;
        r->parent[c->agent->root] = UINT16_MAX;
    } else {
        frame *parent = f - 1;
        f->lo = f->hi = parent->hi;
        for (unsigned i = parent->lo; i < parent->hi; i++) {
            for (uint32_t j = nodes[r->active[i]].child; j != TG_NONE; j = nodes[j].next) {
                const tg_node *n = nodes + j;
                if (n->flags & (TG_N_EACH | TG_N_FIRST)) {
                    if (key.s || ((n->flags & TG_N_FIRST) && !initial)) continue;
                } else {
                    if (!key.s) continue;
                    str name = txt(p, n->key);
                    if (!eq(key, name) && (!(n->flags & TG_N_FOLD) || !equal_fold(key, name))) continue;
                    unsigned mask = n->flags >> TG_N_TYPES;
                    if (v.type == TG_T_NULL && mask && !(mask & (TG_T_NULL | TG_T_LIST))) continue; // see TG_N_TYPES
                    seen *o = r->old + j;
                    bool merge = (n->flags & TG_N_MERGE) && o->parent == parent->id && o->object && v.type == TG_T_OBJECT;
                    if (o->parent == parent->id) {
                        if (merge) f->id = o->id;
                        for (unsigned k = o->lo; k < o->hi; k++) {
                            unsigned owner = r->owner[k];
                            if (!merge)
                                while (owner != UINT16_MAX && owner > j) owner = r->parent[owner];
                            if (owner == j) r->field[k] = UINT16_MAX;
                        }
                    }
                    *o = (seen){parent->id, merge ? o->lo : c->used_values, c->used_values, f->id, v.type == TG_T_OBJECT};
                }
                r->parent[j] = r->active[i];
                if (f->hi == N(p, NODES)) return TG_E_LIMIT;
                r->active[f->hi++] = (uint16_t)j;
            }
        }
    }
    f->from = c->used_values;
    for (unsigned i = f->lo; i < f->hi; i++) {
        unsigned mask = nodes[r->active[i]].flags >> TG_N_TYPES;
        if (mask && v.type == TG_T_NULL) continue;
        if (mask && !(mask & v.type)) return TG_E_JSON;
        // A scalar or list in place of the amount's parent is malformed,
        // unlike an object that simply omits the amount.
        if (v.type != TG_T_OBJECT && v.type != TG_T_NULL) {
            for (unsigned j = nodes[r->active[i]].child; j != TG_NONE; j = nodes[j].next) {
                if (nodes[j].flags & (TG_N_EACH | TG_N_FIRST)) continue;
                EACH(k, nodes[j].fields) {
                    unsigned field = IDX(p, k);
                    if (AT(p, FIELDS, tg_field)[field].transform != TG_X_AMOUNT) continue;
                    if (c->used_values == TG_MAX_VALUES) return TG_E_LIMIT;
                    r->owner[c->used_values] = r->active[i];
                    r->field[c->used_values] = (uint16_t)field;
                    c->values[c->used_values++] = literal(lit("invalid"));
                }
            }
        }
        EACH(k, nodes[r->active[i]].fields) {
            if (c->used_values == TG_MAX_VALUES) return TG_E_LIMIT;
            r->owner[c->used_values] = r->active[i];
            r->field[c->used_values] = (uint16_t)IDX(p, k);
            tg_value *out = &c->values[c->used_values++];
            *out = v;
            if (v.type == TG_T_NUMBER && AT(p, FIELDS, tg_field)[IDX(p, k)].transform == TG_X_WHOLE && !whole(out)) return TG_E_JSON;
        }
    }
    f->to = c->used_values;
    return TG_OK;
}
static void finish(reader *r, frame *f, const uint8_t *end) {
    for (unsigned i = f->from; i < f->to; i++) r->call->values[i].raw_len = (uint32_t)(end - f->start);
    if (f->start != r->base && f[-1].start[0] == '{')
        for (unsigned i = f->lo; i < f->hi; i++) r->old[r->active[i]].hi = r->call->used_values;
}

static void part(buf *b, tg_value v) {
    str raw = {v.raw, v.raw_len};
    if (v.type == TG_T_TEXT) decode(b, raw);
    else if (v.type == TG_T_NULL) add(b, "<nil>");
    else if (v.type == TG_T_NUMBER && tg_parse_number(raw.s, raw.n, &v.num)) {
        char tmp[40];
        size_t n = tg_number_text(v.num, tmp);
        put(b, (str){(uint8_t *)tmp, (uint32_t)n});
    } else put(b, raw);
}
// One iterative grammar for calls, value rendering, log tails and plug-in replies.
static inline __attribute__((always_inline)) int parse(str input, reader *r, buf *b, int flat, const char *const *names,
                                                       tg_value *values) {
    frame stack[TG_MAX_DEPTH + 1];
    unsigned depth = 0;
    const uint8_t *end = input.s + input.n, *p = skip(input.s, end);
    if (!b && (p == end || *p != '{')) return TG_E_JSON;
    if (r) r->base = p;
    bool initial = true, separator = false;
    for (;;) {
        frame *f = stack + depth;
        str key = {0};
        char local[128];
        f->capture = NULL;
        if (depth && *f[-1].start == '{') {
            uint8_t kind;
            bool simple = true;
            const uint8_t *q = token(p, end, &kind, &simple);
            if (!q || kind != TG_T_TEXT) return TG_E_JSON;
            str raw = {p, (uint32_t)(q - p)};
            if (b) {
                if (flat && separator) byte(b, ' ');
                decode(b, raw);
                if (!flat) byte(b, ':');
                separator = true;
            }
            if ((r && f[-1].lo < f[-1].hi) || (names && depth == 1)) {
                key = (str){p + 1, raw.n - 2};
                if (!simple) {
                    buf d = {local, 0, sizeof local};
                    if (!decode(&d, raw)) {
                        if (r) {
                            d = space(r->call);
                            if (!decode(&d, raw)) return TG_E_LIMIT;
                        } else d = (buf){local, 0, 0};
                    }
                    key = view(d);
                }
                if (names && depth == 1) {
                    for (unsigned i = 0; names[i]; i++)
                        if (eq(key, lit(names[i]))) {
                            if (values[i].type) return TG_E_JSON;
                            f->capture = values + i;
                            break;
                        }
                    if (flat && !f->capture) return TG_E_JSON;
                }
            }
            p = skip(q, end);
            if (p == end || *p != ':') return TG_E_JSON;
            p = skip(p + 1, end);
        }
        tg_value v = {.next = TG_NONE, .raw = p};
        bool simple = true;
        f->start = p;
        p = token(p, end, &v.type, &simple);
        if (!p) return TG_E_JSON;
        v.raw_len = (uint32_t)(p - v.raw);
        if (v.type == TG_T_TEXT && simple) {
            v.text = v.raw + 1;
            v.text_len = v.raw_len - 2;
        }
        if (r) {
            int e = collect(r, f, key, initial, v);
            if (e) return e;
        }
        if (f->capture) *f->capture = v;
        if (v.type >= TG_T_LIST) {
            if (depth == TG_MAX_DEPTH) return TG_E_LIMIT;
            if (b && !flat) add(b, v.type == TG_T_LIST ? "[" : "map[");
            p = skip(p, end);
            if (p == end) return TG_E_JSON;
            if (*p != (v.type == TG_T_LIST ? ']' : '}')) {
                depth++;
                initial = true;
                continue;
            }
            p++;
            if (b && !flat) byte(b, ']');
        } else if (b) {
            if (flat && separator) byte(b, ' ');
            part(b, v);
            separator = true;
        }
        for (;;) {
            if (r) finish(r, f, p);
            if (f->capture) f->capture->raw_len = (uint32_t)(p - f->start);
            p = skip(p, end);
            if (!depth) return p == end ? TG_OK : TG_E_JSON;
            if (p == end) return TG_E_JSON;
            if (*p == ',') {
                if (b && !flat) byte(b, ' ');
                p = skip(p + 1, end);
                initial = false;
                break;
            }
            --f;
            --depth;
            if (*p++ != (*f->start == '{' ? '}' : ']')) return TG_E_JSON;
            if (b && !flat) byte(b, ']');
        }
    }
}
bool json_object(str json, const char *const *names, tg_value *values) {
    return json.n && parse(json, NULL, NULL, 0, names, values) == TG_OK;
}
bool plugin_reply(str json, const char *const *names, tg_value *values) {
    return json.n && parse(json, NULL, NULL, 1, names, values) == TG_OK;
}
bool render(buf *b, str raw, int form) { return parse(raw, NULL, b, form, NULL, NULL) == TG_OK && b->n <= b->cap; }

// A common input consists of objects with short unescaped string members.
// Bind them directly. Shared fields, repeated members and collections need
// the full reader's per-place history.
static bool direct(tg_call *c, const uint8_t *p, const uint8_t *end) {
    const tg_policy *pol = c->policy;
    const tg_node *nodes = AT(pol, NODES, tg_node);
    uint32_t root = c->agent->root;
    if (nodes[root].fields.count || nodes[root].flags >> TG_N_TYPES || *p++ != '{') return false;
    uint64_t used = 0;
    uint32_t parents[8], depth = 0, parent = root;
    while (p < end) {
        if (*p++ != '"') return false;
        const uint8_t *key = p;
        p = plain_run(p, end);
        while (p < end && *p != '"') {
            if (*p < 32 || *p >= 128 || *p == '\\') return false;
            p++;
        }
        if (end - p < 4 || p[1] != ':') return false;
        str k = {key, (uint32_t)(p - key)};
        p += 2;
        uint32_t match = TG_NONE;
        if (parent != TG_NONE)
            for (uint32_t j = nodes[parent].child; j != TG_NONE; j = nodes[j].next) {
                const tg_node *n = nodes + j;
                if (n->flags & (TG_N_EACH | TG_N_FIRST)) continue;
                str name = txt(pol, n->key);
                // Reject different ASCII prefixes before a full case-insensitive comparison.
                // Non-ASCII aliases still need Unicode folding.
                if (name.n >= 8 && k.n >= 8) {
                    uint64_t a, b;
                    memcpy(&a, name.s, sizeof a);
                    memcpy(&b, key, sizeof b);
                    if (!(a & UINT64_C(0x8080808080808080)) && ((a ^ b) & UINT64_C(0xdfdfdfdfdfdfdfdf))) continue;
                } else if (name.n && k.n && *name.s < 128 && (*name.s | 32) != (*key | 32)) continue;
                if (!eq(k, name) && (!(n->flags & TG_N_FOLD) || !equal_fold(k, name))) continue;
                uint64_t bit = UINT64_C(1) << (j & 63);
                if (match != TG_NONE || (used & bit)) return false;
                used |= bit;
                match = j;
            }
        const tg_node *node = match == TG_NONE ? NULL : nodes + match;
        unsigned mask = node ? node->flags >> TG_N_TYPES : 0;
        if (*p == '{') {
            if (depth == 8 || (node && node->fields.count) || (mask && !(mask & TG_T_OBJECT))) return false;
            parents[depth++] = parent;
            parent = match;
            p++;
            continue;
        }
        if (*p != '"' || (mask && !(mask & TG_T_TEXT)) || (node && node->child != TG_NONE)) return false;
        const uint8_t *raw = p++;
        p = plain_run(p, end);
        while (p < end && *p != '"') {
            if (*p < 32 || *p >= 128 || *p == '\\') return false;
            p++;
        }
        if (p == end) return false;
        p++;
        if (node) EACH(i, node->fields) {
                unsigned f = IDX(pol, i);
                if (c->count[f]) return false;
                unsigned j = c->used_values++;
                c->first[f] = c->last[f] = j;
                c->count[f] = 1;
                c->values[j] = (tg_value){.type = TG_T_TEXT,
                                          .next = TG_NONE,
                                          .raw = raw,
                                          .raw_len = (uint32_t)(p - raw),
                                          .text = raw + 1,
                                          .text_len = (uint32_t)(p - raw - 2)};
            }
        while (p < end && *p == '}') {
            p++;
            if (!depth) return p == end;
            parent = parents[--depth];
        }
        if (p == end || *p++ != ',') return false;
    }
    return false;
}

int tg_read_call(tg_call *c, const tg_policy *p, uint32_t agent, const void *json, size_t len, void *arena, size_t size) {
    if (agent >= N(p, AGENTS)) return TG_E_AGENT;
    if (len > TG_MAX_INPUT) return TG_E_SIZE;
    if (!json || !len) return TG_E_JSON;
    if (!arena) return TG_E_LIMIT;
    c->policy = p;
    c->agent = AT(p, AGENTS, tg_agent) + agent;
    c->arena = arena;
    c->arena_size = size;
    c->arena_used = -(uintptr_t)arena % _Alignof(uint32_t);
    uint32_t nf = N(p, FIELDS);
    if (c->arena_used + 3 * nf * sizeof(uint32_t) > size) return TG_E_LIMIT;
    c->first = (uint32_t *)(void *)(c->arena + c->arena_used);
    c->last = c->first + nf;
    c->count = c->last + nf;
    c->arena_used += 3 * nf * sizeof(uint32_t);
    for (bool fast = len < 1024;; fast = false) {
        c->used_values = 0;
        memset(c->first, 255, nf * sizeof *c->first);
        memset(c->count, 0, nf * sizeof *c->count);
        if (!fast) break;
        if (direct(c, json, (const uint8_t *)json + len)) return fields(c);
    }
    unsigned nn = N(p, NODES);
    reader *r = scratch(c, sizeof *r + nn * (sizeof(seen) + 2 * sizeof(uint16_t)));
    if (!r) return TG_E_LIMIT;
    r->call = c;
    r->active = (uint16_t *)(r->old + nn);
    r->parent = r->active + nn;
    memset(r->old, 0, nn * sizeof(seen));
    int err = parse((str){json, (uint32_t)len}, r, NULL, 0, NULL, NULL);
    c->arena_size = size;
    if (err) return err;
    for (unsigned i = 0; i < c->used_values; i++) {
        unsigned f = r->field[i];
        if (f == UINT16_MAX) continue;
        tg_value *v = &c->values[i];
        if (v->type == TG_T_NUMBER && !tg_parse_number(v->raw, v->raw_len, &v->num)) v->flags = TG_V_BAD_NUMBER;
        if (!c->count[f]++) c->first[f] = i;
        else c->values[c->last[f]].next = i;
        c->last[f] = i;
    }
    return fields(c);
}
