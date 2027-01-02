#include "tg_hook.h"
#include "internal.h"
#include <stdio.h>
#include <stdlib.h>

static tg_call call;
static tg_result result;
static uint8_t arena[TG_ARENA_SIZE];
static char input[TG_MAX_INPUT + 3], reason[TG_REASON_SIZE], escaped[6 * TG_REASON_SIZE + 1];
static void quote(str s) {
    buf b = {escaped, 0, sizeof escaped};
    escape(&b, s);
    if (b.n > b.cap) exit(2);
    fwrite(b.s, 1, b.n, stdout);
}
static void ids(const tg_policy *p, bool applied) {
    bool comma = false;
    putchar('[');
    for (unsigned i = 0; i < result.count; i++) {
        const tg_rule_result *x = result.rule + i;
        if (applied ? !x->applied : !x->matched) continue;
        const tg_rule_rec *r = &RULE(p, x->rule);
        if (comma) putchar(',');
        comma = true;
        putchar('"');
        quote(txt(p, AT(p, POLICIES, tg_policy_rec)[r->policy].id));
        putchar('/');
        quote(txt(p, r->id));
        putchar('"');
    }
    putchar(']');
}
static void show(const tg_policy *p) {
    tg_result *r = &result;
    if (r->blocked) {
        printf("{\"blocked\":\"%s\"}\n", r->blocked);
        return;
    }
    size_t n = tg_reason(p, r, reason, sizeof reason);
    if (n >= sizeof reason) {
        puts("{\"blocked\":\"reason limit\"}");
        return;
    }
    printf("{\"decision\":\"%s\",\"action_taken\":\"%s\",\"effective_mode\":\"%s\",\"is_near_miss\":%s,"
           "\"policies_matched\":%u,\"rules_evaluated\":%u,\"rules_triggered\":%u,\"matched\":",
           action_name(r->decision), action_name(r->action), r->mode ? "shadow" : "enforcement",
           r->near_miss ? "true" : "false", r->policies, r->rules, r->triggered);
    ids(p, false);
    printf(",\"applied\":");
    ids(p, true);
    printf(",\"decision_reason\":\"");
    quote((str){(const uint8_t *)reason, (uint32_t)n});
    puts("\"}");
}
int main(int argc, char **argv) {
    const char *file = NULL, *name = "envelope";
    unsigned mode = TG_NONE;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-agent") && i + 1 < argc) name = argv[++i];
        else if (!strcmp(argv[i], "-mode") && i + 1 < argc) mode = !strcmp(argv[++i], "shadow");
        else if (!file) file = argv[i];
        else return 2;
    }
    FILE *fp = file ? fopen(file, "rb") : NULL;
    if (!fp || fseek(fp, 0, SEEK_END)) return 2;
    long len = ftell(fp);
    if (len <= 0 || (size_t)len > TG_MAX_FILE || fseek(fp, 0, SEEK_SET)) return 2;
    void *data = malloc((size_t)len);
    tg_policy p;
    if (!data || fread(data, 1, len, fp) != (size_t)len || tg_open(&p, data, len)) {
        fprintf(stderr, "invalid rules file\n");
        free(data);
        return 2;
    }
    fclose(fp);
    uint32_t agent = tg_find_agent(&p, name);
    if (agent == TG_NONE) {
        free(data);
        return 2;
    }
    if (mode == TG_NONE) mode = SET(&p).caller_mode;
    for (;;) {
        int ch;
        size_t n = 0;
        while ((ch = getchar()) != EOF && ch != '\n')
            if (n < sizeof input) input[n++] = (char)ch;
        if (!n && ch == EOF) break;
        if (n && input[n - 1] == '\r') n--;
        int e = tg_read_call(&call, &p, agent, input, n, arena, sizeof arena);
        if (e == TG_E_JSON) puts("{\"error\":\"json\"}");
        else if (e) printf("{\"blocked\":\"%s\"}\n", tg_error_text(e));
        else {
            tg_decide(&p, &call, &tg_os_host, mode, &result);
            show(&p);
        }
    }
    free(data);
    return ferror(stdin) || fflush(stdout) || ferror(stdout) ? 2 : 0;
}
