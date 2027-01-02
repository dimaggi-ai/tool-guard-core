// order RULES: NaN, the infinities and what is no number let a rule with gt, gte, lt or lte match, also under NOT.
// The leaves, the steps and two constants replace those of the sample.
#include "internal.h"
#include <assert.h>
#include <stdio.h>

enum { X = 8, LIST = 9, OTHER = 11, LIMIT = 2, UNUSED = 3 }; // fields and constants of tests/fixture.py
enum { LEAF, NEVER, ALWAYS };
static tg_call c;
static tg_result r;
static tg_policy p;
static _Alignas(8) uint8_t data[TG_MAX_FILE], arena[TG_ARENA_SIZE];
static tg_const consts[16];
static tg_leaf leaves[3];
static unsigned checks;

static bool denied(const tg_step *code, unsigned n, const char *params) {
    char line[256];
    int len = snprintf(line, sizeof line, "{\"tool_name\":\"run\",\"parameters\":{%s}}", params);
    assert(len > 0 && (size_t)len < sizeof line);
    p.sec[TG_S_CODE] = code;
    p.count[TG_S_CODE] = n;
    ((tg_rule_rec *)&RULE(&p, 0))->code = (tg_range){0, n};
    assert(!tg_read_call(&c, &p, 0, line, (size_t)len, arena, sizeof arena));
    tg_decide(&p, &c, NULL, TG_ENFORCE, &r);
    assert(!r.blocked && r.policies == 1 && (r.action == TG_DENY || r.action == TG_ALLOW));
    checks++;
    return r.action == TG_DENY;
}
static void expect(const char *name, bool want, const tg_step *code, unsigned n, const char *params) {
    bool got = denied(code, n, params);
    if (got != want) fprintf(stderr, "%s kind %u op %u {%s}: %s\n", name, leaves[LEAF].kind, leaves[LEAF].b, params, got ? "denied" : "allowed");
    assert(got == want);
}
static void number_const(unsigned i, double v) {
    consts[i].is_num = 1;
    memcpy(consts[i].num, &v, sizeof v);
}
// The compiler writes `value: "NaN"` as a text. It takes the place of the hash of the rules, which no decision reads.
static void text_const(unsigned i, const char *s) {
    consts[i] = (tg_const){.text = {SET(&p).policy_hash.off, (uint32_t)strlen(s)}, .type = TG_T_TEXT};
    memcpy((char *)txt(&p, consts[i].text).s, s, strlen(s) + 1);
}
#define CODE(...) (const tg_step[]){__VA_ARGS__}, sizeof((tg_step[]){__VA_ARGS__}) / sizeof(tg_step)
#define DO(x) {TG_OP_LEAF, x}
#define NOT {TG_OP_NOT, 0}
#define AND(n) {TG_OP_JF, n}
#define OR(n) {TG_OP_JT, n}

int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *fp = fopen(argv[1], "rb");
    assert(fp);
    size_t n = fread(data, 1, sizeof data, fp);
    fclose(fp);
    assert(!tg_open(&p, data, n));
    assert(N(&p, CONSTS) <= sizeof consts / sizeof *consts);
    memcpy(consts, AT(&p, CONSTS, tg_const), N(&p, CONSTS) * sizeof *consts);
    number_const(LIMIT, 500);
    number_const(UNUSED, 99);
    p.sec[TG_S_CONSTS] = consts;
    p.sec[TG_S_LEAVES] = leaves;
    p.count[TG_S_LEAVES] = 3;
    leaves[NEVER] = (tg_leaf){.kind = TG_L_CMP, .field = OTHER, .a = UNUSED, .b = TG_EQ};
    leaves[ALWAYS] = (tg_leaf){.kind = TG_L_EXISTS, .field = OTHER};

    const struct {
        const char *name;
        const tg_step *code;
        unsigned n;
        bool inverted;
    } shapes[] = {
        {"plain", CODE(DO(LEAF)), false},
        {"not", CODE(DO(LEAF), NOT), true},
        {"not not", CODE(DO(LEAF), NOT, NOT), false},
        {"not not not", CODE(DO(LEAF), NOT, NOT, NOT), true},
        {"not or", CODE(DO(NEVER), OR(1), DO(LEAF), NOT), true},
        {"not or, first", CODE(DO(LEAF), OR(1), DO(NEVER), NOT), true},
        {"not and", CODE(DO(ALWAYS), AND(1), DO(LEAF), NOT), true},
        {"not and, first", CODE(DO(LEAF), AND(1), DO(ALWAYS), NOT), true},
        {"and not", CODE(DO(ALWAYS), AND(2), DO(LEAF), NOT), true},
        {"and not, first", CODE(DO(LEAF), NOT, AND(1), DO(ALWAYS)), true},
        {"or not", CODE(DO(NEVER), OR(2), DO(LEAF), NOT), true},
        {"not and (or, always)", CODE(DO(LEAF), OR(1), DO(NEVER), AND(1), DO(ALWAYS), NOT), true},
        {"not (not leaf or never)", CODE(DO(LEAF), NOT, OR(1), DO(NEVER), NOT), false},
    };
    const char *odd[] = {"\"NaN\"", "\"nan\"", "\"inf\"", "\"Inf\"", "\"+Inf\"", "\"-inf\"", "\"-Inf\"", "\"Infinity\"", "\"-Infinity\"",
                         "1e999", "-1e999", "\"1e999\"", "\"-1e999\"", "\"abc\"", "\"\"", "null", "true", "{}", "[1]"};
    const struct {
        const char *text;
        int sign; // against 500
    } finite[] = {{"10", -1}, {"\"10\"", -1}, {"-1e300", -1}, {"500", 0}, {"\"5e2\"", 0}, {"501", 1}, {"\"501\"", 1}, {"1e300", 1}};
    char params[128];
    for (unsigned kind = TG_L_CMP; kind <= TG_L_CMP_FIELD; kind++)
        for (unsigned op = TG_GT; op <= TG_LE; op++) {
            leaves[LEAF] = (tg_leaf){.kind = kind, .field = X, .a = kind == TG_L_CMP ? LIMIT : OTHER, .b = op};
            for (unsigned s = 0; s < sizeof shapes / sizeof *shapes; s++) {
                for (unsigned i = 0; i < sizeof odd / sizeof *odd; i++) {
                    snprintf(params, sizeof params, "\"x\":%s,\"other\":500", odd[i]);
                    expect(shapes[s].name, true, shapes[s].code, shapes[s].n, params);
                    if (kind == TG_L_CMP) continue;
                    snprintf(params, sizeof params, "\"x\":10,\"other\":%s", odd[i]);
                    expect(shapes[s].name, true, shapes[s].code, shapes[s].n, params);
                    snprintf(params, sizeof params, "\"x\":%s,\"other\":%s", odd[i], odd[i]);
                    expect(shapes[s].name, true, shapes[s].code, shapes[s].n, params);
                }
                // A finite value keeps the plain meaning of NOT.
                for (unsigned i = 0; i < sizeof finite / sizeof *finite; i++) {
                    int sign = finite[i].sign;
                    bool fits = op == TG_GT ? sign > 0 : op == TG_GE ? sign >= 0 : op == TG_LT ? sign < 0 : sign <= 0;
                    snprintf(params, sizeof params, "\"x\":%s,\"other\":500", finite[i].text);
                    expect(shapes[s].name, fits != shapes[s].inverted, shapes[s].code, shapes[s].n, params);
                }
            }
            // A missing value is no value that cannot be compared.
            expect("missing", false, shapes[0].code, shapes[0].n, "\"other\":500");
        }

    // One value of a list that cannot be compared is enough, wherever it stands.
    leaves[LEAF] = (tg_leaf){.kind = TG_L_CMP, .field = LIST, .a = LIMIT, .b = TG_LT};
    const char *lists[] = {"\"items\":[\"NaN\",10]", "\"items\":[10,\"NaN\"]"};
    for (unsigned i = 0; i < 2; i++)
        for (unsigned s = 0; s < 2; s++) expect("list", true, shapes[s].code, shapes[s].n, lists[i]);
    expect("list", true, shapes[0].code, shapes[0].n, "\"items\":[501,10]");
    expect("list", false, shapes[1].code, shapes[1].n, "\"items\":[501,10]");

    // A limit that is not finite.
    const char *limit[] = {"NaN", "-Inf", "Infinity", "1e999"};
    for (unsigned i = 0; i < sizeof limit / sizeof *limit; i++) {
        text_const(LIMIT, limit[i]);
        for (unsigned op = TG_GT; op <= TG_LE; op++) {
            leaves[LEAF] = (tg_leaf){.kind = TG_L_CMP, .field = X, .a = LIMIT, .b = op};
            for (unsigned s = 0; s < 2; s++) expect(limit[i], true, shapes[s].code, shapes[s].n, "\"x\":10");
        }
    }

    // Equality is as before: the spellings of infinity are equal, NaN equals nothing.
    const struct {
        const char *constant, *value;
        bool equal;
    } same[] = {{"Infinity", "\"Inf\"", true}, {"infinity", "\"+Inf\"", true}, {"-Inf", "\"-infinity\"", true}, {"Infinity", "\"-Inf\"", false},
                {"NaN", "\"NaN\"", false},     {"NaN", "\"nan\"", false},      {"1e999", "1e999", true},         {"Infinity", "1e999", false}};
    for (unsigned i = 0; i < sizeof same / sizeof *same; i++) {
        text_const(LIMIT, same[i].constant);
        snprintf(params, sizeof params, "\"x\":%s", same[i].value);
        leaves[LEAF] = (tg_leaf){.kind = TG_L_CMP, .field = X, .a = LIMIT, .b = TG_EQ};
        expect("eq", same[i].equal, shapes[0].code, shapes[0].n, params);
        leaves[LEAF].b = TG_NE;
        expect("neq", !same[i].equal, shapes[0].code, shapes[0].n, params);
        leaves[LEAF] = (tg_leaf){.kind = TG_L_IN, .field = X, .a = LIMIT, .b = 1};
        expect("in", same[i].equal, shapes[0].code, shapes[0].n, params);
        expect("not in", !same[i].equal, shapes[1].code, shapes[1].n, params);
    }
    printf("order: %u decisions\n", checks);
}
