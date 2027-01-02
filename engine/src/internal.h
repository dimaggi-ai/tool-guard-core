#ifndef TG_INTERNAL_H
#define TG_INTERNAL_H
#include "tg_engine.h"
#include <string.h>

#define AT(p, secname, T) ((const T *)(p)->sec[TG_S_##secname])
#define N(p, s) ((p)->count[TG_S_##s])
#define EACH(i, r) for (uint32_t i = (r).first; i < (r).first + (r).count; ++i)
#define ITEMS(i, p, s) for (uint32_t i = 0; i < N(p, s); ++i)
#define RULE(p, i) AT(p, RULES, tg_rule_rec)[i]
#define CONSTANT(p, i) AT(p, CONSTS, tg_const)[i]
#define SET(p) AT(p, SETTINGS, tg_settings)[0]
#define IDX(p, i) AT(p, INDEXES, uint32_t)[i]

typedef struct {
    const uint8_t *s;
    uint32_t n;
} str;
static inline str txt(const tg_policy *p, tg_text t) { return (str){AT(p, STRINGS, uint8_t) + t.off, t.len}; }
static inline uint8_t tool_key(str name) {
    return name.n ? (uint8_t)(name.n * 31 + *name.s) : 0;
}
static inline str lit(const char *s) { return (str){(const uint8_t *)s, (uint32_t)strlen(s)}; }
static inline bool eq(str a, str b) { return a.n == b.n && (!a.n || !memcmp(a.s, b.s, a.n)); }
typedef struct {
    char *s;
    size_t n, cap;
} buf;
static inline void put(buf *b, str x) {
    if (b->n < b->cap && x.n) memmove(b->s + b->n, x.s, x.n < b->cap - b->n ? x.n : b->cap - b->n);
    b->n += x.n;
}
static inline void add(buf *b, const char *s) { put(b, lit(s)); }
static inline void byte(buf *b, uint8_t x) {
    if (b->n < b->cap) b->s[b->n] = (char)x;
    b->n++;
}
static inline str view(buf b) { return (str){(const uint8_t *)b.s, (uint32_t)b.n}; }
#ifndef TG_LEFTOVER // The memory check of the tests marks what an earlier text or table left behind.
#define TG_LEFTOVER(p, n) ((void)(p), (void)(n))
#endif
static inline buf space(tg_call *c) {
    buf b = {(char *)c->arena + c->arena_used, 0, c->arena_size - c->arena_used};
    TG_LEFTOVER(b.s, b.cap);
    return b;
}
// Temporary tables grow down from the high end. Restore arena_size when they leave scope.
static inline void *scratch(tg_call *c, size_t bytes) {
    if (bytes > c->arena_size - c->arena_used) return NULL;
    size_t n = c->arena_size - bytes, pad = (uintptr_t)(c->arena + n) % _Alignof(max_align_t);
    if (pad > n - c->arena_used) return NULL;
    c->arena_size = n - pad;
    TG_LEFTOVER(c->arena + c->arena_size, bytes);
    return c->arena + c->arena_size;
}
static inline bool save(tg_call *c, buf b) {
    if (b.n > b.cap) return false;
    c->arena_used += b.n;
    return true;
}
static inline tg_value *first(tg_call *c, uint32_t f) { return c->first[f] == TG_NONE ? NULL : &c->values[c->first[f]]; }
static inline str string_of(tg_value *v) { return v ? (str){v->text, v->text_len} : lit(""); }
static inline tg_value literal(str s) {
    return (tg_value){.type = TG_T_TEXT, .text = s.s, .text_len = s.n, .next = TG_NONE};
}
static inline double number(const tg_const *k) {
    double d;
    memcpy(&d, k->num, 8);
    return d;
}

int take(str *s);
bool valid_utf8(str s);
bool for_patterns(tg_call *c, tg_value *v);
bool equal_fold(str a, str b);
str trim(str s);
int fields(tg_call *c);
bool render(buf *b, str raw, int form);
bool plugin_reply(str json, const char *const *names, tg_value *values);
bool json_object(str json, const char *const *names, tg_value *values);
int hex(int c);
void rune(buf *b, int x);
bool decode(buf *b, str raw);
void escape(buf *b, str s);
const char *action_name(unsigned a);
void tables(const tg_policy *p, const tg_scan *x, str s, uint8_t *hit, bool fifth);
bool scan(const tg_policy *p, const tg_scan *s, str text, uint32_t *work, uint32_t *seen);
bool path_match(tg_call *c, const tg_host *host, const tg_leaf *l, str path, const char **error);
bool shell_writes(tg_call *c, uint32_t field, str data);
bool marked_lines(tg_call *c, uint32_t field, str marks);
#endif
