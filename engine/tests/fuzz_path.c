// Random names, folders and answers of the system for path_match. The parts of an input end with the byte 0xff.
#include "internal.h"
#include <stdlib.h>

typedef struct {
    str text;
    unsigned ways, calls;
} answer;
static tg_call c;

static size_t copy(char *out, size_t cap, str s) {
    if (s.n >= cap) return cap;
    memcpy(out, s.s, s.n);
    return s.n;
}
static size_t folder(void *user, char *out, size_t cap) { return copy(out, cap, ((answer *)user)->text); }
static size_t resolve(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found) {
    answer *a = user;
    unsigned way = a->ways >> 4 * (a->calls++ & 3) & 15;
    *found |= way >> 2;
    if (a->calls > 40 || (way & 3) == 3) return 0;
    return (way & 3) == 2 ? cap : copy(out, cap, way & 1 ? a->text : (str){(const uint8_t *)path, (uint32_t)len});
}
// Every text gets memory of its own size, so that the sanitizer sees a byte that is read behind it.
static str part(const uint8_t **p, const uint8_t *end) {
    uint32_t n = 0;
    while (*p + n < end && (*p)[n] != 0xff) n++;
    uint8_t *s = malloc(n + !n);
    if (!s) abort();
    memcpy(s, *p, n);
    *p += n + (*p + n < end);
    return (str){s, n};
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6) return 0;
    const uint8_t *p = data + 6, *end = data + size;
    str value = part(&p, end), cwd = part(&p, end);
    answer a = {part(&p, end), data[0] | (unsigned)data[1] << 8, 0};
    str names = {p, (uint32_t)(end - p)}; // the last two parts are the folders of the rule
    const uint8_t *second = memchr(p, 0xff, names.n);
    uint32_t n = second ? (uint32_t)(second - p) : names.n, from = n + (second != NULL);
    tg_settings set = {.flags = data[2] & (TG_SET_WINDOWS | TG_SET_FOLD)};
    tg_const texts[2] = {{.type = TG_T_TEXT, .text = {0, n}}, {.type = TG_T_TEXT, .text = {from, names.n - from}}};
    tg_policy policy = {.sec = {[TG_S_SETTINGS] = &set, [TG_S_CONSTS] = texts, [TG_S_STRINGS] = p},
                        .count = {[TG_S_SETTINGS] = 1, [TG_S_CONSTS] = 2, [TG_S_STRINGS] = names.n}};
    tg_leaf leaf = {.kind = TG_L_PATH, .b = 1 + (second != NULL)};
    leaf.flags = (data[3] & 126) | data[4] % (leaf.b + 1) << TG_LF_OPEN_SHIFT;
    uint32_t fields[TG_F_COUNT];
    c.first = fields;
    memset(fields, 0xff, sizeof fields);
    if (data[2] & 1) c.first[TG_F_CWD] = 0;
    c.values[0] = (tg_value){.type = TG_T_TEXT, .text = cwd.s, .text_len = cwd.n, .next = TG_NONE};
    c.policy = &policy;
    c.arena_size = data[5] * data[5] / 8;
    tg_host host = {.user = &a, .cwd = folder, .resolve = resolve};
    bool hit[2] = {0};
    const char *error[2] = {0};
    unsigned other = 1;
    for (unsigned i = 0; i < 2 && other; i++, a.calls = 0) { // behind the first byte both kinds of slashes are the same on Windows
        c.arena = malloc(c.arena_size + !c.arena_size);
        if (!c.arena) abort();
        hit[i] = path_match(&c, &host, &leaf, value, error + i);
        free(c.arena);
        if (i && (hit[0] != hit[1] || error[0] != error[1])) abort();
        if (!(set.flags & TG_SET_WINDOWS)) break;
        other = 0;
        for (uint32_t k = 1; k < value.n; k++) if (value.s[k] == '\\') ((uint8_t *)value.s)[k] = '/', other = 1;
    }
    free((void *)value.s);
    free((void *)cwd.s);
    free((void *)a.text.s);
    return 0;
}
