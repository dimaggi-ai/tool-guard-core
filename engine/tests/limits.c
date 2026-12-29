#include "internal.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static _Alignas(8) uint8_t file[TG_MAX_FILE], base[65536];
static tg_policy p, orig;
static tg_call c;
static tg_result result;
static char arena[TG_ARENA_SIZE], input[TG_MAX_INPUT + 1];
static const unsigned widths[] = {1, 1, 40, 76, 72, 8, 28, 20, 28, 24, 4, 12, 24, 16, 16, 56, 24, 136};
static const unsigned limits[] = {0,
                                  0,
                                  1,
                                  TG_MAX_POLICIES,
                                  TG_MAX_RULES,
                                  TG_MAX_CODE,
                                  TG_MAX_LEAVES,
                                  TG_MAX_FIELDS,
                                  TG_MAX_NODES,
                                  TG_MAX_CONSTS,
                                  TG_MAX_INDEXES,
                                  TG_MAX_SCANS,
                                  TG_MAX_SCANS,
                                  TG_MAX_SCANS,
                                  TG_MAX_INSTS,
                                  TG_MAX_PLUGINS,
                                  TG_MAX_TOOLS,
                                  TG_MAX_AGENTS};

static void sign_file(void) {
    tg_header *h = (tg_header *)file;
    uint64_t sum = tg_checksum(h + 1, h->total_size - sizeof *h);
    memcpy(h->checksum, &sum, 8);
}
static void *section(unsigned i) { return file + ((tg_header *)file)->section[i].off; }
static void build(bool large_consts) {
    tg_header *h = (tg_header *)file;
    memcpy(file, base, sizeof *h);
    unsigned start = sizeof *h;
    for (unsigned i = 0; i < TG_S_COUNT; i++) {
        unsigned count = limits[i] ? limits[i] : orig.count[i];
        // All maxima together exceed the 64 MiB file limit. Exercise them in two layouts.
        if (large_consts && i == TG_S_LEAVES) count = TG_MAX_RULES;
        if (!large_consts && (i == TG_S_CONSTS || i == TG_S_INDEXES)) count = orig.count[i];
        if (large_consts && i == TG_S_INSTS) count = TG_MAX_PROG;
        if (i == TG_S_STRINGS) count += 2 * TG_MAX_AGENTS;
        if (i == TG_S_DATA) count = 256 + 4 * TG_MAX_STATES + (TG_MAX_STATES + 7) / 8;
        assert(count <= (TG_MAX_FILE - start) / widths[i]);
        h->section[i].off = start;
        h->section[i].count = count;
        for (unsigned j = 0; j < count; j++) {
            unsigned k = j < orig.count[i] ? j : 0;
            if (i == TG_S_NODES && j >= orig.count[i]) k = orig.count[i] - 1;
            if (orig.count[i]) memcpy(file + start, (const uint8_t *)orig.sec[i] + k * widths[i], widths[i]);
            start += widths[i];
        }
        start = (start + 3) & ~3u;
    }
    h->total_size = start;
    tg_policy_rec *pol = section(TG_S_POLICIES);
    for (unsigned i = 0; i < TG_MAX_POLICIES; i++) {
        pol[i].rules = (tg_range){i * 16, 16};
        pol[i].scans = (tg_range){i * 16, 16};
    }
    tg_rule_rec *rules = section(TG_S_RULES);
    tg_step *code = section(TG_S_CODE);
    tg_leaf *leaves = section(TG_S_LEAVES);
    for (unsigned i = 0; i < TG_MAX_RULES; i++) {
        rules[i].policy = i / 16;
        rules[i].code = (tg_range){i * 16, 16};
        for (unsigned j = i * 16; j < (i + 1) * 16; j++) {
            unsigned leaf = large_consts ? i : j;
            code[j] = (tg_step){TG_OP_LEAF, leaf};
            leaves[leaf].a = i;
        }
    }
    tg_agent *ag = section(TG_S_AGENTS);
    for (unsigned i = 1; i < TG_MAX_AGENTS; i++) {
        ag[i].name = (tg_text){N(&orig, STRINGS) + 2 * i, 1};
        ((char *)section(TG_S_STRINGS))[ag[i].name.off] = (char)('a' + i);
    }
    tg_table *tables = section(TG_S_TABLES);
    uint8_t *d = section(TG_S_DATA);
    const unsigned offset = 256 + 4 * TG_MAX_STATES;
    memset(d + 268, 0, offset - 268 + (TG_MAX_STATES + 7) / 8);
    d[offset] = 2;
    for (unsigned i = 0; i < TG_MAX_SCANS; i++) {
        tables[i].last = offset;
        tables[i].states = 3;
    }
    tables[0].states = TG_MAX_STATES;
    tg_prog *progs = section(TG_S_PROGS);
    for (unsigned i = 0; i < h->section[TG_S_INSTS].count / TG_MAX_PROG; i++)
        progs[i].insts = (tg_range){i * TG_MAX_PROG, TG_MAX_PROG};
    tg_inst *codepoints = section(TG_S_INSTS);
    for (unsigned i = 1; i < TG_MAX_SCANS; i++) if (progs[i].insts.count == 2) progs[i].insts.first = 2;
    codepoints[0].next = TG_MAX_PROG - 1;
    codepoints[TG_MAX_PROG - 1] = codepoints[1];
    sign_file();
}
static void maximums(void) {
    tg_header *h = (tg_header *)file;
    assert(!tg_open(&p, file, h->total_size));
    for (unsigned i = 2; i < TG_S_COUNT; i++) {
        if (h->section[i].count != limits[i]) continue;
        h->section[i].count++;
        assert(tg_open(&p, file, h->total_size) == TG_E_FILE);
        h->section[i].count--;
    }
    tg_table *table = section(TG_S_TABLES);
    table->states++;
    sign_file();
    assert(tg_open(&p, file, h->total_size) == TG_E_FILE);
    table->states--;
    tg_prog *prog = section(TG_S_PROGS);
    prog->insts.count++;
    sign_file();
    assert(tg_open(&p, file, h->total_size) == TG_E_FILE);
    prog->insts.count--;
    tg_field *field = (tg_field *)section(TG_S_FIELDS) + TG_MAX_FIELDS - 1, old = *field;
    field->transform = TG_X_JOIN;
    for (field->arg = 127; field->arg < 129; field->arg++) {
        sign_file();
        assert(tg_open(&p, file, h->total_size) == (field->arg > 127 ? TG_E_FILE : 0));
    }
    *field = old;
    h->total_size = TG_MAX_FILE;
    sign_file();
    assert(!tg_open(&p, file, TG_MAX_FILE));
    const char *sample = "{\"tool_name\":\"run\",\"parameters\":{\"x\":\"!\"}}";
    assert(!tg_read_call(&c, &p, 0, sample, strlen(sample), arena, sizeof arena));
    tg_decide(&p, &c, NULL, 0, &result);
    assert(result.count == TG_MAX_RULES && result.triggered == TG_MAX_RULES && result.action == TG_DENY);
    c.arena_size = c.arena_used + 2 * TG_MAX_PROG * sizeof(uint32_t);
    tg_decide(&p, &c, NULL, 0, &result);
    assert(result.blocked && result.action == TG_DENY && !result.count);
    assert(!tg_read_call(&c, &p, 0, sample, strlen(sample), arena, sizeof arena));
    tg_decide(&p, &c, NULL, 0, &result);
    char why[TG_REASON_SIZE];
    assert(tg_reason(&p, &result, why, sizeof why) >= sizeof why && why[sizeof why - 1] == 0);
}
static void sets(void) {
    tg_header *h = (tg_header *)file;
    memcpy(file, base, orig.size);
    unsigned start = h->section[TG_S_INDEXES].count;
    unsigned off = h->section[TG_S_SCANS].off;
    memmove(file + off + 16, file + off, h->total_size - off);
    h->total_size += 16;
    for (unsigned i = TG_S_SCANS; i < TG_S_COUNT; i++) h->section[i].off += 16;
    h->section[TG_S_INDEXES].count += 4;
    uint32_t *pairs = (uint32_t *)section(TG_S_INDEXES) + start;
    tg_inst *inst = section(TG_S_INSTS);
    *inst = (tg_inst){TG_I_SET, start, 2, 1};
    memcpy(pairs, (uint32_t[]){33, 40, 0xfffd, 0x10ffff}, 16);
    sign_file();
    assert(!tg_open(&p, file, h->total_size));
    const char *sample = "{\"tool_name\":\"run\",\"parameters\":{\"x\":\"!\"}}";
    assert(!tg_read_call(&c, &p, 0, sample, strlen(sample), arena, sizeof arena));
    tg_decide(&p, &c, NULL, 0, &result);
    assert(!result.blocked && !result.triggered); // the fixture negates this scan
    uint32_t work = 0, rows[6] = {0};
    assert(scan(&p, section(TG_S_SCANS), lit("\xff"), &work, rows + 4));
    assert(scan(&p, section(TG_S_SCANS), lit("🙂"), &work, rows + 4));
    assert(!scan(&p, section(TG_S_SCANS), lit("中"), &work, rows + 4));
    uint32_t *targets[] = {&inst->a, &inst->a, &inst->b, &inst->b, &inst->next, pairs, pairs+2, pairs+2, pairs+3};
    uint32_t bad[] = {start + 1, UINT32_MAX, 0, 1u << 31, 2, 41, 40, 1, 0x110000};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
        uint32_t old = *targets[i];
        *targets[i] = bad[i];
        sign_file();
        assert(tg_open(&p, file, h->total_size) == TG_E_FILE);
        *targets[i] = old;
    }
}
static void blocked(void) {
    memcpy(file, base, orig.size);
    tg_header *h = (tg_header *)file;
    tg_step *step = section(TG_S_CODE);
    assert(step[1].op == TG_OP_NOT);
    assert(!tg_open(&p, file, orig.size));
    const char *sample = "{\"tool_name\":\"run\",\"parameters\":{\"x\":\"\\u0021!!!\"}}";
    assert(!tg_read_call(&c, &p, 0, sample, strlen(sample), arena, sizeof arena));
    c.arena_size = c.arena_used;
    tg_decide(&p, &c, NULL, 0, &result);
    assert(result.blocked && result.action == TG_DENY && !result.count);
    // A long chain of splits repeats at every byte. No instruction accepts.
    unsigned off = h->section[TG_S_INSTS].off, delta = (1024 - 2) * 16;
    memmove(file + off + delta, file + off, h->total_size - off);
    h->total_size += delta;
    for (unsigned i = TG_S_INSTS + 1; i < TG_S_COUNT; i++) h->section[i].off += delta;
    h->section[TG_S_INSTS].count = 1024;
    ((tg_prog *)section(TG_S_PROGS))->insts.count = 1024;
    tg_inst *inst = section(TG_S_INSTS);
    for (unsigned i = 0; i < 1023; i++) inst[i] = (tg_inst){TG_I_SPLIT, i + 1, i, 0};
    inst[1023] = (tg_inst){TG_I_FAIL, 0, 0, 0};
    sign_file();
    assert(!tg_open(&p, file, h->total_size));
    unsigned n = (unsigned)sprintf(input, "{\"tool_name\":\"run\",\"parameters\":{\"x\":\"");
    memset(input + n, 'a', 400000);
    strcpy(input + n + 400000, "\"}}");
    assert(!tg_read_call(&c, &p, 0, input, strlen(input), arena, sizeof arena));
    tg_decide(&p, &c, NULL, 0, &result);
    assert(result.blocked && strstr(result.blocked, "work") && result.action == TG_DENY && !result.count);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *fp = fopen(argv[1], "rb");
    assert(fp);
    size_t n = fread(base, 1, sizeof base, fp);
    fclose(fp);
    assert(!tg_open(&orig, base, n));
    build(false);
    maximums();
    memset(file, 0, sizeof file);
    build(true);
    maximums();
    sets();
    blocked();
}
