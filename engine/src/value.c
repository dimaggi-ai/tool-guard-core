#include "internal.h"
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include "case.inc"

int take(str *s) {
    int x = *s->s++;
    s->n--;
    if (x < 128) return x;
    unsigned n = x < 224 ? 1 : x < 240 ? 2 : 3;
    if (x < 194 || x > 244 || s->n < n) return -1;
    x &= 127 >> (n + 1);
    for (unsigned i = 0; i < n; i++) {
        if ((s->s[i] & 192) != 128) return -1;
        x = x * 64 + (s->s[i] & 63);
    }
    if ((n == 2 && x < 2048) || (n == 3 && x < 65536) || (x >= 0xd800 && x <= 0xdfff) || x > 0x10ffff) return -1;
    s->s += n;
    s->n -= n;
    return x;
}
void rune(buf *b, int x) {
    if (x < 128) {
        byte(b, x);
        return;
    }
    if (x >= 65536) {
        byte(b, 240 | (x >> 18));
        byte(b, 128 | ((x >> 12) & 63));
    } else if (x >= 2048) byte(b, 224 | (x >> 12));
    else byte(b, 192 | (x >> 6));
    if (x >= 2048) byte(b, 128 | ((x >> 6) & 63));
    byte(b, 128 | (x & 63));
}
bool valid_utf8(str s) {
    while (s.n) {
        while (s.n >= 8) {
            uint64_t chunk;
            memcpy(&chunk, s.s, sizeof chunk);
            if (chunk & UINT64_C(0x8080808080808080)) break;
            s.s += 8;
            s.n -= 8;
        }
        if (s.n && take(&s) < 0) return false;
    }
    return true;
}
// A pattern reads a damaged byte as U+FFFD. The text keeps the byte, because it can be part of a file name.
bool for_patterns(tg_call *c, tg_value *v) {
    str s = string_of(v);
    if (valid_utf8(s)) return true;
    buf b = space(c);
    while (s.n) {
        int x = take(&s);
        rune(&b, x < 0 ? 0xfffd : x);
    }
    v->flags = TG_V_BYTES;
    v->raw = view(b).s;
    v->raw_len = (uint32_t)b.n;
    return save(c, b);
}
static int convert(int x, bool fold) {
    if (x < 128) return fold ? x - 32 * (x >= 'a' && x <= 'z') : x + 32 * (x >= 'A' && x <= 'Z');
    unsigned a = x & 1 ? ODD_START : 0, b = x & 1 ? sizeof cases / sizeof *cases : ODD_START;
    while (a < b) {
        unsigned i = (a + b) / 2;
        if (x < cases[i].lo) b = i;
        else if (x > cases[i].hi) a = i + 1;
        else return x + (fold ? cases[i].fold : cases[i].lower);
    }
    return x;
}
bool equal_fold(str a, str b) {
    while (a.n && b.n && *a.s < 128 && *b.s < 128) {
        unsigned x = *a.s++, y = *b.s++;
        a.n--;
        b.n--;
        if (x != y && ((x ^ y) != 32 || (x | 32) < 'a' || (x | 32) > 'z')) return false;
    }
    while (a.n && b.n)
        if (convert(take(&a), true) != convert(take(&b), true)) return false;
    return !a.n && !b.n;
}
static bool blank(int x) {
    return (x >= 9 && x <= 13) || x == 32 || x == 133 || x == 160 || x == 0x1680 || (x >= 0x2000 && x <= 0x200a) ||
           x == 0x2028 || x == 0x2029 || x == 0x202f || x == 0x205f || x == 0x3000;
}
str trim(str s) {
    while (s.n) {
        str t = s;
        if (!blank(take(&t))) break;
        s = t;
    }
    while (s.n) {
        uint32_t n = s.n - 1;
        while (n && (s.s[n] & 192) == 128) n--;
        str t = {s.s + n, s.n - n};
        if (!blank(take(&t)) || t.n) break;
        s.n = n;
    }
    return s;
}
int hex(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : 16;
}
static int unit(const uint8_t *p) { return hex(p[0]) * 4096 + hex(p[1]) * 256 + hex(p[2]) * 16 + hex(p[3]); }
// The tokenizer has checked escapes and both quotes already.
bool decode(buf *b, str s) {
    s.s++;
    s.n -= 2;
    while (s.n) {
        const uint8_t *a = s.s;
        while (s.n && *s.s < 128 && *s.s != '\\') {
            s.s++;
            s.n--;
        }
        if (s.s != a) put(b, (str){a, (uint32_t)(s.s - a)});
        if (!s.n) break;
        int x = take(&s);
        if (x == '\\') {
            x = take(&s);
            if (x == 'u') {
                x = unit(s.s);
                s.s += 4;
                s.n -= 4;
                if (x >= 0xd800 && x <= 0xdbff && s.n >= 6 && s.s[0] == '\\' && s.s[1] == 'u') {
                    int y = unit(s.s + 2);
                    if (y >= 0xdc00 && y <= 0xdfff) {
                        x = 65536 + 1024 * (x - 0xd800) + y - 0xdc00;
                        s.s += 6;
                        s.n -= 6;
                    }
                }
                if (x >= 0xd800 && x <= 0xdfff) x = -1;
            } else {
                const char *codes = "bfnrt", *k = strchr(codes, x);
                if (k) x = "\b\f\n\r\t"[k - codes];
            }
        }
        rune(b, x < 0 ? 0xfffd : x);
    }
    return b->n <= b->cap;
}
void escape(buf *b, str s) {
    static const char digits[] = "0123456789abcdef";
    while (s.n) {
        int x = take(&s);
        if (x == '"' || x == '\\') {
            byte(b, '\\');
            byte(b, x);
        } else if (x >= 8 && x <= 13 && x != 11) {
            byte(b, '\\');
            byte(b, "btn fr"[x - 8]);
        } else if (x < 32 || x == 0x2028 || x == 0x2029) {
            if (x < 0) x = 0xfffd;
            add(b, "\\u");
            for (int j = 12; j >= 0; j -= 4) byte(b, digits[(x >> j) & 15]);
        } else rune(b, x);
    }
}

// Keep more digits than any binary64 midpoint, plus one sticky digit.
bool tg_parse_number(const uint8_t *text, size_t len, double *out) {
    if (!len || len > UINT32_MAX) return false;
    str s = trim((str){text, (uint32_t)len});
    if (!s.n) return false;
    const uint8_t *p = s.s, *end = p + s.n;
    bool sign = *p == '-' || *p == '+', neg = *p == '-';
    if (sign) p++;
    if (p == end) return false;
    str name = {p, (uint32_t)(end - p)};
    if (name.n <= 8 && ((*p | 32) == 'i' || (*p | 32) == 'n')) {
        if (!sign && equal_fold(name, lit("NaN"))) *out = NAN;
        else if (equal_fold(name, lit("inf")) || equal_fold(name, lit("infinity"))) *out = neg ? -INFINITY : INFINITY;
        else return false;
        return true;
    }
    bool h = end - p >= 2 && *p == '0' && (p[1] | 32) == 'x';
    char tmp[850];
    int n = 0, kept = 0, base = h ? 16 : 10;
    if (neg) tmp[n++] = '-';
    if (h) {
        p += 2;
        tmp[n++] = '0';
        tmp[n++] = 'x';
    }
    bool dot = false, digits = false, sticky = false, prev = h;
    long long exp = 0;
    for (; p < end; p++) {
        int x = *p;
        if (x == '_') {
            if (!prev || p + 1 == end || hex(p[1]) >= base) return false;
            prev = false;
        } else if (x == '.' && !dot) {
            dot = true;
            prev = false;
        } else if (hex(x) < base) {
            prev = digits = true;
            exp -= dot;
            if (!kept && x == '0') continue;
            if (kept < 800) {
                tmp[n++] = (char)x;
                kept++;
            } else {
                exp++;
                sticky |= x != '0';
            }
        } else break;
    }
    if (!digits) return false;
    if (sticky) {
        tmp[n++] = '1';
        exp--;
    }
    if (h) exp *= 4;
    if (p < end) {
        if ((*p++ | 32) != (h ? 'p' : 'e')) return false;
        bool minus = p < end && *p == '-';
        if (p < end && (minus || *p == '+')) p++;
        long long v = 0;
        prev = false;
        for (; p < end; p++) {
            if (*p == '_' && prev) {
                prev = false;
                continue;
            }
            if (hex(*p) >= 10) return false;
            if (v < 20000000000LL) v = v * 10 + *p - '0';
            prev = true;
        }
        if (!prev) return false;
        exp += minus ? -v : v;
    } else if (h) return false;
    if (!kept) {
        *out = neg ? -0.0 : 0.0;
        return true;
    }
    snprintf(tmp + n, sizeof tmp - n, "%c%lld", h ? 'p' : 'e', exp);
    *out = strtod(tmp, NULL);
    return isfinite(*out);
}
size_t tg_number_text(double v, char out[40]) {
    if (!isfinite(v)) {
        strcpy(out, isnan(v) ? "NaN" : v < 0 ? "-Inf" : "+Inf");
        return strlen(out);
    }
    char *t = out;
    if (signbit(v)) {
        *t++ = '-';
        v = -v;
    }
    if (v < 1000000 && (uint32_t)v == v) return (size_t)(t - out) + sprintf(t, "%u", (unsigned)v);
    char tmp[48], digits[20] = {0};
    int n = 0, e = 0;
    for (int precision = 0; precision <= 16; precision++) {
        snprintf(tmp, sizeof tmp, "%.*e", precision, v);
        char *q = strchr(tmp, 'e');
        e = atoi(q + 1);
        // At powers of two the interval above v is wider than the one below.
        double back = strtod(tmp, NULL);
        if (back != v && precision < 16) {
            if (back > v || q[-1] == '9') continue;
            q[-1]++;
            if (strtod(tmp, NULL) != v) continue;
        }
        for (char *p = tmp; p < q; p++)
            if (*p >= '0' && *p <= '9') digits[n++] = *p;
        break;
    }
    if (e < -4 || e > 5) {
        *t++ = digits[0];
        if (n > 1) {
            *t++ = '.';
            memcpy(t, digits + 1, n - 1);
            t += n - 1;
        }
        t += sprintf(t, "e%+03d", e);
    } else {
        for (int i = e < 0 ? e : 0; i < n || i <= e; i++) {
            if (i == e + 1) *t++ = '.';
            *t++ = i < 0 || i >= n ? '0' : digits[i];
        }
    }
    *t = 0;
    return (size_t)(t - out);
}

const uint8_t *tg_text_of(tg_call *c, tg_value *v, int form, uint32_t *len) {
    if (form && v->flags == TG_V_JOINED) {
        *len = v->raw_len;
        return v->raw;
    }
    bool flat = form && v->type >= TG_T_LIST;
    if (!flat && v->text) {
        *len = v->text_len;
        return v->text;
    }
    buf b = space(c);
    if (!v->raw) return NULL;
    str raw = {v->raw, v->raw_len};
    if (!(v->type == TG_T_TEXT ? decode(&b, raw) : render(&b, raw, flat)) || !save(c, b)) return NULL;
    *len = (uint32_t)b.n;
    if (!flat) {
        v->text = view(b).s;
        v->text_len = *len;
    }
    return view(b).s;
}
uint32_t tg_field_values(tg_call *c, uint32_t f) { return f < N(c->policy, FIELDS) ? c->first[f] : TG_NONE; }
static int set(tg_call *c, uint32_t f, tg_value v) {
    uint32_t i = c->first[f];
    if (i == TG_NONE) {
        if (c->used_values == TG_MAX_VALUES) return TG_E_LIMIT;
        c->first[f] = i = c->used_values++;
    }
    c->last[f] = i;
    c->count[f] = 1;
    c->values[i] = v;
    return TG_OK;
}
static int normalize(tg_call *c) {
    const tg_agent *a = c->agent;
    tg_value *v = first(c, TG_F_TOOL);
    if (v && v->type != TG_T_TEXT) return TG_E_JSON;
    if (a->flags & TG_AG_KEEP_NAME) return TG_OK;
    str name = trim(string_of(v)), group = txt(c->policy, a->default_group);
    if (!name.n) name = txt(c->policy, a->default_tool);
    else {
        buf b = space(c);
        while (name.n && *name.s < 128) {
            uint8_t x = *name.s++;
            byte(&b, (x >= 'A' && x <= 'Z') ? x + 32 : x);
            name.n--;
        }
        while (name.n) rune(&b, convert(take(&name), false));
        if (!save(c, b)) return TG_E_LIMIT;
        name = view(b);
    }
    const tg_policy *p = c->policy;
    // Skip unlikely aliases in bulk. Verify every candidate in the original order.
    uint8_t key = tool_key(name);
    const uint8_t *at = p->tool_keys + a->tools.first, *end = at + a->tools.count;
    while ((at = memchr(at, key, (size_t)(end - at)))) {
        const tg_tool *t = AT(p, TOOLS, tg_tool) + (at - p->tool_keys);
        at++;
        if (eq(name, txt(p, t->native))) {
            name = txt(p, t->tool);
            group = txt(p, t->group);
            break;
        }
    }
    if (set(c, TG_F_TOOL, literal(name))) return TG_E_LIMIT;
    return set(c, TG_F_GROUP, literal(group));
}
static double amount(tg_value *v, bool *invalid) {
    if (!v) return 0;
    double n;
    if (v->type == TG_T_NUMBER && !v->flags) n = v->num;
    else if (v->type == TG_T_TEXT) {
        str x = string_of(v);
        while (x.n && (*x.s == ' ' || *x.s == '\t')) {
            x.s++;
            x.n--;
        }
        while (x.n && (x.s[x.n - 1] == ' ' || x.s[x.n - 1] == '\t')) x.n--;
        if (!x.n) return 0;
        if (trim(x).n != x.n || !tg_parse_number(x.s, x.n, &n)) return (*invalid = true), 1e18;
    } else return (*invalid = true), 1e18;
    if (!isfinite(n) || n < 0) return (*invalid = true), 1e18;
    return n;
}
static bool join(tg_call *c, unsigned f, uint8_t sep) {
    tg_value joined = {0};
    bool both = false;
    for (int form = 0; form < 2; form++) {
        buf b = space(c);
        for (uint32_t i = c->first[f]; i != TG_NONE; i = c->values[i].next) {
            tg_value *v = c->values + i;
            if (i != c->first[f]) byte(&b, sep);
            if (v->type >= TG_T_LIST) both = true;
            if (v->text) put(&b, string_of(v));
            else if (!render(&b, (str){v->raw, v->raw_len}, form)) return false;
        }
        if (!save(c, b)) return false;
        if (!form) joined = literal(view(b));
        else {
            joined.flags = TG_V_JOINED;
            joined.raw = view(b).s;
            joined.raw_len = (uint32_t)b.n;
        }
        if (!both) break;
    }
    return !set(c, f, joined);
}
int fields(tg_call *c) {
    const tg_policy *p = c->policy;
    const tg_agent *a = c->agent;
    tg_text fallback[] = {a->agent_id, a->session_id, a->org_id};
    for (unsigned i = 0; i < 3; i++)
        if (c->first[i + TG_F_AGENT] == TG_NONE && set(c, i + TG_F_AGENT, literal(txt(p, fallback[i])))) return TG_E_LIMIT;
    ITEMS(i, p, FIELDS) {
        const tg_field *f = AT(p, FIELDS, tg_field) + i;
        if (c->first[i] == TG_NONE && f->dflt != TG_NONE) {
            const tg_const *k = &CONSTANT(p, f->dflt);
            tg_value v = literal(txt(p, k->text));
            v.type = k->type;
            v.num = number(k);
            if (set(c, i, v)) return TG_E_LIMIT;
        }
        tg_value *v = first(c, i);
        if (v && !v->text && (i < TG_F_COUNT || f->transform == TG_X_AMOUNT)) {
            uint32_t n;
            if (!tg_text_of(c, v, 0, &n)) return TG_E_LIMIT;
        }
        if (f->transform == TG_X_AMOUNT) {
            if (v && v->type == TG_T_NUMBER && !v->flags && v->num >= 0 && isfinite(v->num) && c->count[i] == 1) continue;
            bool invalid = false;
            double d = amount(v, &invalid);
            buf b = space(c);
            char tmp[40];
            size_t n = tg_number_text(d, tmp);
            put(&b, (str){(const uint8_t *)tmp, (uint32_t)n});
            if (!save(c, b)) return TG_E_LIMIT;
            tg_value val = literal(view(b));
            val.type = TG_T_NUMBER;
            val.num = d;
            val.flags = invalid ? TG_V_BAD_AMOUNT : 0;
            if (set(c, i, val)) return TG_E_LIMIT;
        } else if (v && f->transform == TG_X_JOIN) {
            if (!join(c, i, (uint8_t)f->arg)) return TG_E_LIMIT;
        } else if (v && f->transform != TG_X_NONE && f->transform != TG_X_WHOLE) {
            str data = txt(p, CONSTANT(p, f->arg).text);
            if (!(f->transform == TG_X_WRITES ? shell_writes : marked_lines)(c, i, data)) return TG_E_LIMIT;
        }
    }
    return normalize(c);
}
