#include "internal.h"
#include <stdlib.h>
#include <stdio.h>
#ifndef __has_feature // GCC 13
#define __has_feature(x) 0
#endif
#if __has_feature(memory_sanitizer)
#include <sanitizer/msan_interface.h>
#define FORGET(x) __msan_poison(&(x), sizeof(x)) // nothing of an earlier call may be read
#else
#define FORGET(x) (void)(x)
#endif

static tg_call c;
static tg_result r;
static tg_policy p;
static uint8_t arena[TG_ARENA_SIZE];
static _Alignas(8) uint8_t file[TG_MAX_FILE];

#ifdef FUZZ_CALL
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    FILE *f = fopen(getenv("TG_FUZZ_POLICY"), "rb");
    if (!f || tg_open(&p, file, fread(file, 1, sizeof file, f))) abort();
    fclose(f);
    return 0;
}
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
#ifndef FUZZ_CALL
    if (size < sizeof(tg_header) || size > sizeof file || (size & 3)) return 0;
    memcpy(file, data, size);
    tg_header *h = (tg_header *)file;
    h->total_size = (uint32_t)size;
    uint64_t sum = tg_checksum(h + 1, (uint32_t)(size - sizeof *h));
    memcpy(h->checksum, &sum, sizeof sum);
    if (tg_open(&p, file, size)) return 0;
    static const char sample[] = "{\"tool_name\":\"run\",\"parameters\":{\"x\":\"!\",\"items\":[1,2]}}";
    data = (const uint8_t *)sample;
    size = sizeof sample - 1;
#endif
    FORGET(c);
    FORGET(r);
    FORGET(arena);
    int status = tg_read_call(&c, &p, 0, data, size, arena, sizeof arena);
#ifdef FUZZ_CALL
    // Leading whitespace sends compact inputs through the general reader.
    if (size < 1024) {
        static tg_call other;
        static uint8_t scratch[TG_ARENA_SIZE];
        uint8_t prefixed[1025] = {' '};
        FORGET(other);
        FORGET(scratch);
        if (size) memcpy(prefixed + 1, data, size);
        if (tg_read_call(&other, &p, 0, prefixed, size + 1, scratch, sizeof scratch) != status) abort();
        if (!status) ITEMS(f, &p, FIELDS) {
                if (c.count[f] != other.count[f]) abort();
                uint32_t i = c.first[f], j = other.first[f];
                while (i != TG_NONE) {
                    if (j == TG_NONE || c.values[i].type != other.values[j].type) abort();
                    uint32_t n, m;
                    const uint8_t *s = tg_text_of(&c, c.values + i, 0, &n);
                    const uint8_t *t = tg_text_of(&other, other.values + j, 0, &m);
                    if (!s || !t || n != m || memcmp(s, t, n)) abort();
                    i = c.values[i].next;
                    j = other.values[j].next;
                }
            }
    }
#endif
    if (!status) {
        tg_decide(&p, &c, NULL, TG_ENFORCE, &r);
        char why[128];
        tg_reason(&p, &r, why, sizeof why);
        tg_message(&p, &r, why, sizeof why);
        for (unsigned i = 0; i < c.used_values; i++) {
            uint32_t n;
            tg_text_of(&c, c.values + i, 0, &n);
            tg_text_of(&c, c.values + i, 1, &n);
        }
    }
    return 0;
}
