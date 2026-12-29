// values RULES FIELD: reads one call per line and prints the values of the field, one line for each call.
// A text is printed as "text", an unknown file as ?"text".
#include "internal.h"
#include <stdio.h>
#include <stdlib.h>

static tg_call c;
static tg_policy p;
static _Alignas(8) uint8_t file[TG_MAX_FILE], arena[TG_ARENA_SIZE];
static char input[TG_MAX_INPUT + 2], out[6 * TG_MAX_INPUT];

int main(int argc, char **argv) {
    FILE *f = argc == 3 ? fopen(argv[1], "rb") : NULL;
    if (!f || tg_open(&p, file, fread(file, 1, sizeof file, f))) return 2;
    fclose(f);
    uint32_t field = 0;
    while (field < N(&p, FIELDS) && !eq(txt(&p, AT(&p, FIELDS, tg_field)[field].name), lit(argv[2]))) field++;
    if (field == N(&p, FIELDS)) return 2;
    while (fgets(input, sizeof input, stdin)) {
        int e = tg_read_call(&c, &p, 0, input, strcspn(input, "\n"), arena, sizeof arena);
        if (e) printf("error %s", tg_error_text(e));
        else for (uint32_t i = c.first[field]; i != TG_NONE; i = c.values[i].next) {
                uint32_t n;
                tg_value *v = &c.values[i];
                buf b = {out, 0, sizeof out};
                const uint8_t *s = v->text ? v->text : tg_text_of(&c, v, 0, &n);
                escape(&b, (str){s, v->text ? v->text_len : n});
                printf("%s%s\"%.*s\"", i == c.first[field] ? "" : " ", v->type == TG_T_NULL ? "?" : "", (int)b.n, out);
            }
        putchar('\n');
    }
    return 0;
}
