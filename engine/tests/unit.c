#include "os.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

static tg_call c;
static tg_result r;
static tg_policy p;
static _Alignas(8) uint8_t data[TG_MAX_FILE], arena[TG_ARENA_SIZE], input[TG_MAX_INPUT + 1];
static int parse_line(const char *s) { return tg_read_call(&c, &p, 0, s, strlen(s), arena, sizeof arena); }
static void expect(unsigned field, int form, const char *text) {
    tg_value *v = first(&c, field);
    assert(v);
    uint32_t n;
    const uint8_t *s = tg_text_of(&c, v, form, &n);
    assert(s && eq((str){s, n}, lit(text)));
}
static void json(void) {
    const char *bad[] = {"",
                         "null",
                         "42",
                         "[]",
                         "{",
                         "{,}",
                         "{} {}",
                         "{\"tool_name\":5}",
                         "{\"x\":01}",
                         "{\"x\":.1}",
                         "{\"x\":1.}",
                         "{\"x\":-}",
                         "{\"x\":1e-}",
                         "{\"x\":[1,]}",
                         "{\"a\":{},}",
                         "{\"x\":\"\\u000z\"}",
                         "{\"x\":\"\\x00\"}",
                         "{\"x\":\"\n\"}",
                         "{\"x\":tru}",
                         "{\"x\":[]}x"};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) assert(parse_line(bad[i]) == TG_E_JSON);
    assert(!parse_line(" {\"tool_\\u006eame\":\"run\"    ,\"parameters\":{\"x\":[1,true,null,{\"y\":\"a\"},[]]}} "));
    expect(0, 0, "run");
    expect(8, 0, "[1 true <nil> map[y:a] []]");
    expect(8, 1, "1 true <nil> y a");
    assert(!parse_line("{\"parameters\":{\"x\":\"\\uD800\\udc00\\uD800\xff\"}}"));
    expect(8, 0, "\xf0\x90\x80\x80\xef\xbf\xbd\xef\xbf\xbd");
    assert(!parse_line(
        "{\"tool_name\":\"run\",\"parameters\":{\"x\":\"\\u0000!\",\"amount\":\"-1\",\"items\":[false,\"q\",2.5]}}"));
    expect(7, 0, "1e+18");
    expect(10, 0, "false q 2.5");
    assert(c.count[9] == 3 && first(&c, 8)->type == TG_T_TEXT);
    tg_decide(&p, &c, NULL, 0, &r);
    assert(r.decision == TG_DENY);
    char why[4];
    assert(tg_message(&p, &r, why, sizeof why) == 16 && !strcmp(why, "Rev"));
    assert(!parse_line("{\"parameters\":{\"x\":1e999,\"amount\":\" \\t\"}}"));
    expect(8, 0, "1e999");
    expect(7, 0, "0");
    assert(first(&c, 8)->flags == TG_V_BAD_NUMBER);
    assert(parse_line("{\"parameters\":{\"whole\":1.5,\"whole\":1}}") == TG_E_JSON);
    const char *whole[][2] = {{"1000000", "1000000"}, {"-0", "0"}, {"-12", "-12"}, {"9223372036854775807", "9223372036854775807"},
                              {"-9223372036854775808", "-9223372036854775808"}, {"1.0", 0}, {"1e3", 0}, {"9223372036854775808", 0},
                              {"-9223372036854775809", 0}, {"10000000000000000000", 0}};
    for (unsigned i = 0; i < sizeof whole / sizeof *whole; i++) {
        char line[80];
        snprintf(line, sizeof line, "{\"parameters\":{\"whole\":%s}}", whole[i][0]);
        assert(parse_line(line) == (whole[i][1] ? TG_OK : TG_E_JSON));
        if (whole[i][1]) expect(14, 0, whole[i][1]);
    }
    assert(!parse_line("{\"parameters\":{\"x\":1},\"parameters\":{\"other\":2}}"));
    assert(!c.count[8]);
    expect(11, 0, "2");
    assert(!parse_line("{\"parameters\":{\"x\":1},\"parameters\":{\"x\":2,\"items\":[0]},\"parameters\":{\"items\":[1]}}"));
    assert(!c.count[8]);
    expect(9, 0, "1");
    assert(c.count[9] == 1 && !c.count[8]);
    assert(!parse_line("{\"parameters\":{\"x\":1},\"parameters\":null}"));
    assert(!c.count[8]);
    assert(!parse_line("{\"session_id\":\"a\",\"session_id\":null}"));
    expect(3, 0, "a");
    assert(!parse_line("{\"session_id\":\"a\",\"session_id\":\"b\"}"));
    expect(3, 0, "b");
    assert(!parse_line("{\"parameters\":42}"));
    expect(7, 0, "1e+18");
    assert(!parse_line("{\"parameters\":[]}"));
    expect(7, 0, "1e+18");
    assert(equal_fold(lit("\xe2\x84\xaa"), lit("K")));
    assert(equal_fold(lit("\xc5\xbf"), lit("s")));
    assert(!equal_fold(lit("I"), lit("\xc4\xb1")));
    assert(!parse_line("{\"tool_name\":\"run\\u0000none\"}"));
    tg_decide(&p, &c, NULL, 0, &r);
    assert(!r.policies);
}
static void limits(void) {
    assert(tg_read_call(&c, &p, 0, "{}", 2, arena, 1024) == TG_E_LIMIT);
    assert(!tg_read_call(&c, &p, 0, "{}", 2, arena + 1, sizeof arena - 1));
    assert(c.arena_size == sizeof arena - 1);
    assert(c.last == c.first + N(&p, FIELDS) && c.count == c.last + N(&p, FIELDS));
    tg_decide(&p, &c, NULL, 0, &r);
    assert(!r.blocked && c.arena_size == sizeof arena - 1);
    c.arena_size = c.arena_used + 1024;
    tg_decide(&p, &c, NULL, 0, &r);
    assert(!r.blocked && c.arena_size >= c.arena_used);
    c.arena_size = c.arena_used + 1;
    tg_decide(&p, &c, NULL, 0, &r);
    assert(r.blocked && r.action == TG_DENY && c.arena_size == c.arena_used + 1);
    memset(input, ' ', sizeof input);
    memcpy(input, "{}", 2);
    assert(!tg_read_call(&c, &p, 0, input, TG_MAX_INPUT, arena, sizeof arena));
    assert(tg_read_call(&c, &p, 0, input, sizeof input, arena, sizeof arena) == TG_E_SIZE);
    for (unsigned j = 0; j < 2; j++) {
        size_t depth = TG_MAX_DEPTH - 1 + j;
        char *ptr = (char *)input;
        memcpy(ptr, "{\"q\":", 5);
        ptr += 5;
        memset(ptr, '[', depth);
        ptr += depth;
        memset(ptr, ']', depth);
        ptr += depth;
        strcpy(ptr, "}");
        assert(parse_line((char *)input) == (j ? TG_E_LIMIT : TG_OK));
    }
    for (unsigned j = 0; j < 2; j++) {
        char *ptr = (char *)input;
        ptr += sprintf(ptr, "{\"parameters\":{\"items\":[0");
        for (unsigned i = 1; i < (TG_MAX_VALUES - 4) / 2 + j; i++) {
            memcpy(ptr, ",0", 2);
            ptr += 2;
        }
        strcpy(ptr, "]}}");
        assert(parse_line((char *)input) == (j ? TG_E_LIMIT : TG_OK));
    }
}
// Each beginning of a command text in memory of its own: the sanitizers then see every read behind its end.
// What the arena held before the call must not change the answer.
static void shell(void) {
    static char seen[2][4096];
    const char *texts[] = {
        "x=${a:-\"$b\"}; rm \"${x}\" ${#x} ${", "`rm \\`echo ${x}\\``; rm `${", "echo $'\\x41\\u0042' $\"a\" $((1 + (2))) $(rm a) $(", "cat <<-'E' >a <<F &>b\n\tx\n\tE\n$(rm c)\nF\nrm d",
        "case $a in (b | c) rm ~/d ;; *) cd ~ && rm e;; esac", "for i in a {b,c}; do rm \"$i\"; done; f() { rm x; }; f", "[[ a == b && c =~ ( #) ]]; diff <(rm f) >(rm g); sh -c 'rm h' # i\\\n",
        "P=/a; export ''; rm \"$P\"; read ''; rm \"$P\"", "sed -- ''; sort -- ''; dd -- '' of=; rm -- '' -; cp -t '' -; env -S ''; su -c ''; xargs -- ''",
        "find '' -exec sed -- '' '{}' \\; -o -execdir '' +; cd ''; cd -- ''; rm ''; > ''; '' <<''\n\n"};
    const tg_field *f = AT(&p, FIELDS, tg_field) + 12;
    str lines = txt(&p, CONSTANT(&p, f->arg).text);
    assert(f->transform == TG_X_WRITES);
    for (unsigned k = 0; k < sizeof texts / sizeof *texts; k++) {
        for (size_t n = 0, i = 0; n <= strlen(texts[k]); n += i, i ^= 1) {
            uint8_t *text = malloc(n + !n);
            memset(arena, i ? '-' : 0, 4096);
            assert(text && !parse_line("{}"));
            memcpy(text, texts[k], n);
            c.first[12] = c.last[12] = c.used_values;
            c.count[12] = 1;
            c.values[c.used_values++] = literal((str){text, (uint32_t)n});
            assert(shell_writes(&c, 12, lines));
            buf b = {seen[i], 0, sizeof *seen};
            for (tg_value *v = first(&c, 12); v; v = v->next == TG_NONE ? NULL : &c.values[v->next]) {
                byte(&b, v->type == TG_T_NULL ? '?' : ' ');
                put(&b, string_of(v));
            }
            byte(&b, 0);
            assert(b.n <= b.cap && (!i || !strcmp(seen[0], seen[1])));
            free(text);
        }
    }
}
// A character that cannot begin a match costs time as well.
static void work(void) {
    static const tg_inst insts[] = {{TG_I_RANGE, 'b', 'b', 1}, {TG_I_MATCH, 0, 0, 0}};
    static const tg_prog prog = {{0, 2}, 0, 0};
    static const tg_scan x = {0, TG_SCAN_PROG, 0};
    tg_policy q = {0};
    q.sec[TG_S_INSTS] = insts;
    q.sec[TG_S_PROGS] = &prog;
    uint32_t rows[6] = {0}, steps = 0;
    memset(input, 'a', 4001);
    for (uint32_t n = 0; n < 5; n++, steps = 0) assert(!scan(&q, &x, (str){input, n}, &steps, rows + 4) && steps == 2);
    assert(!scan(&q, &x, (str){input, 4001}, &steps, rows + 4) && steps == 1002);
    steps = TG_MAX_WORK - 1001;
    assert(!scan(&q, &x, (str){input, 4001}, &steps, rows + 4) && steps > TG_MAX_WORK);
    input[4000] = 'b';
    steps = TG_MAX_WORK - 1003;
    assert(scan(&q, &x, (str){input, 4001}, &steps, rows + 4) && steps == TG_MAX_WORK);
}
// /out/link leads to /safe/file/deep, /safe/file/link to /out/deep, everything else is no link.
static size_t follow_link(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found) {
    const char *from[] = {"/out/link/..", "/safe/file/link/.."}, *to[] = {"/safe/file", "/out"};
    (void)user, (void)found;
    for (unsigned i = 0; i < 2; i++)
        if (!strncmp(path, from[i], strlen(from[i])))
            return (size_t)snprintf(out, cap, "%s%s", to[i], path + strlen(from[i]));
    memcpy(out, path, len);
    return len;
}
// The system itself goes up in the text before it follows a link. The user pointer counts the names on a server.
static size_t follow_windows_link(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found) {
    const char *from[] = {"c:/out/link", "c:/out/disk", "c:/out/far", "c:/top", "c:/out/vol", "c:/out/own"},
               *to[] = {"C:\\safe\\file\\deep", "C:\\", "\\\\known\\share", "C:\\safe\\file\\a\\b", "\\\\?\\Volume{0}\\safe", "\\\\known\\c$\\sub"};
    (void)found;
    *(unsigned *)user += path[0] == '/' && path[1] == '/';
    for (unsigned i = 0; i < sizeof from / sizeof *from && !strstr(path, "/.."); i++) {
        size_t n = strlen(from[i]);
        if (len >= n && equal_fold((str){(const uint8_t *)path, (uint32_t)n}, lit(from[i])) && (len == n || path[n] == '/'))
            return (size_t)snprintf(out, cap, "%s%s", to[i], path + n);
    }
    memcpy(out, path, len);
    return len;
}
static size_t no_folder(void *user, char *out, size_t cap) {
    (void)user, (void)out, (void)cap;
    return 0;
}
static void paths(void) {
    char small[1];
    unsigned found = 0;
    assert(os_cwd(NULL, small, sizeof small) >= sizeof small);
#ifndef _WIN32
    assert(os_resolve(NULL, "/", 1, small, sizeof small, &found) >= sizeof small);
#else
    assert(os_resolve(NULL, "C:/", 3, small, sizeof small, &found) >= sizeof small);
#endif
    assert(!parse_line("{\"cwd\":\"/safe\"}"));
    tg_leaf leaf = {.kind = TG_L_PATH, .a = 1, .b = 1, .flags = TG_LF_CLEAN};
    const char *error = NULL;
    assert(path_match(&c, NULL, &leaf, lit("/safe/a/../file"), &error));
    assert(path_match(&c, NULL, &leaf, lit("//safe/a/b/file/x"), &error));
    assert(!path_match(&c, NULL, &leaf, lit("/unsafe/file"), &error));
    assert(!path_match(&c, NULL, &leaf, lit("/safe/file.txt"), &error));
    leaf.flags |= TG_LF_MAKE_ABS;
    assert(path_match(&c, NULL, &leaf, lit("a/file"), &error));
    leaf.flags |= TG_LF_OUTSIDE;
    assert(path_match(&c, NULL, &leaf, lit("../file"), &error));
    leaf.flags = TG_LF_CLEAN | TG_LF_ABS_ONLY;
    assert(!path_match(&c, NULL, &leaf, lit("file"), &error));
    leaf.flags |= TG_LF_OUTSIDE;
    assert(path_match(&c, NULL, &leaf, lit("file"), &error));
    // The system follows a link before it goes up: link/../name is not the name beside the link.
    tg_host host = {.resolve = follow_link};
    leaf.flags = TG_LF_CLEAN | TG_LF_RESOLVE;
    assert(path_match(&c, &host, &leaf, lit("/out/link/../x"), &error));
    assert(!path_match(&c, &host, &leaf, lit("/out/link/x"), &error));
    assert(!path_match(&c, &host, &leaf, lit("/out/a/../x"), &error));
    leaf.flags = TG_LF_RESOLVE;
    assert(path_match(&c, &host, &leaf, lit("/out/link/../x"), &error));
    leaf.flags = TG_LF_CLEAN | TG_LF_RESOLVE | TG_LF_OUTSIDE;
    assert(path_match(&c, &host, &leaf, lit("/safe/file/link/../x"), &error));
    assert(!path_match(&c, &host, &leaf, lit("/safe/file/a/../x"), &error));
    // On Windows only Git Bash follows the link first. C:/out/link leads to C:/safe/file/deep, C:/out/disk to C:/, C:/out/far to
    // a server and C:/top to C:/safe/file/a/b.
    unsigned asked = 0;
    host = (tg_host){.resolve = follow_windows_link, .user = &asked};
    assert(!parse_line("{\"cwd\":\"C:\\\\out\"}"));
    tg_settings *set = (tg_settings *)&SET(&p);
    set->flags |= TG_SET_WINDOWS;
    const char *in[] = {"C:\\out\\link\\..\\x", "/c/out/link/../x", "/c/out/link/../../file/x", "link/../x", "c:safe/file/x", "/tmp/../c/out/link/../x",
                        "/out/disk/safe/a/../file/x", "/out/link/../../../../safe/file/x", "/c/out/a/../../top/../x",
                        "../top/a/../../x", "//known/c$/out/../top/../x", "/proc/cygdrive/c/out/../top/../x", "/cygdrive/c/out/link/../x",
                        "//known/./c$//safe/file/x", "//?/C:/safe/file/x", "/\?\?/UNC/known/c$/safe/file/x", "\\out\\link\\..\\x"};
    const char *no[] = {"/out/a/../x", "/c/out/link/../../x", "/c/out/disk/safe/file/../x", "/c/out/link..x/../x", "c:link/../x",
                        "/tmp/../../link/../x", "/c", "/cygdrive/x", "/procs/x", "\\c\\safe\\file\\x", "\\proc\\x"};
    for (unsigned i = 0; i < 2; i++) {
        leaf.flags = TG_LF_RESOLVE | TG_LF_MAKE_ABS | (i ? TG_LF_CLEAN : 0);
        for (unsigned k = 0; k < sizeof in / sizeof *in; k++) assert(path_match(&c, &host, &leaf, lit(in[k]), &error));
        for (unsigned k = 0; k < sizeof no / sizeof *no; k++) assert(!path_match(&c, &host, &leaf, lit(no[k]), &error) && !error);
    }
    // A server that neither the rule nor the current folder names is not asked for the file: it would learn the user's login data.
    const char *far[] = {"//server/share/link/x", "//server/share/a/../x", "/tmp/../..//server/share/../x", "/c/out/far/a/../x"};
    for (unsigned k = 0; k < sizeof far / sizeof *far; k++) assert(!path_match(&c, &host, &leaf, lit(far[k]), &error) && !error && !asked);
    leaf.flags = TG_LF_RESOLVE | TG_LF_FAIL_FITS;
    assert(path_match(&c, &host, &leaf, lit(far[0]), &error) && !asked);
    leaf.flags = TG_LF_RESOLVE;
    assert(!parse_line("{}"));
    host.cwd = no_folder;
    assert(!path_match(&c, &host, &leaf, lit(far[0]), &error) && !asked);
    assert(!parse_line("{\"cwd\":\"\\\\\\\\SERVER\\\\share\\\\a\"}"));
    assert(!path_match(&c, &host, &leaf, lit(far[0]), &error) && asked);
    // A name without a drive or share begins at the share of the current folder. So does the folder of this rule.
    assert(path_match(&c, &host, &leaf, lit("//server/share/safe/file/x"), &error));
    assert(path_match(&c, &host, &leaf, lit("/safe/file/x"), &error));
    assert(!error);
    // Above a drive or share Git Bash has other folders than Windows, and more names for every file below "/proc". A device
    // name without a drive or share is no file.
    const char *above[] = {"C:/..", "C:\\out\\..\\..\\c\\safe\\file\\x", "/c/top/../../x", "/tmp/../c/top/../../x", "../../c/safe/file/x", "/cygdrive/c/../x",
                           "/c/out/disk/../c/safe/file/x", "/c/out/disk/../proc/self/cwd/x", "/c/out/far/..", "/c/out/far/../c$/safe/file/x",
                           "/c/out/far/a/../../c$/safe/file/x", "//known/c$/../c$/safe/file/x", "//known/share/a/../../../c/safe/file/x", "//known/../x", "//../c/safe/file/x"};
    const char *odd[] = {"/proc/self/cwd/x", "/tmp/../proc/self/root/c/safe/file/x", "/proc/cygdrive/../self/cwd/x", "/proc/cygdrive/x", "//?/pipe/x", "//./UNC/",
                         "//./x/../C:/safe/file/x", "/\?\?/C:x", "vol", "/c/out/vol/file/x"};
    const char *many[] = {"///c/safe/file/x", "\\\\/c/safe/file/x", "/\\\\safe\\file\\x", "\\\\\\safe\\file\\x", "////server/share/x", "///\?/C:/safe/file/x", "///"};
    assert(!parse_line("{\"cwd\":\"C:\\\\out\"}"));
    leaf.flags |= TG_LF_MAKE_ABS;
    for (unsigned i = 0; i < 2; i++, leaf.flags |= TG_LF_CLEAN) {
        for (unsigned k = 0; k < sizeof above / sizeof *above; k++, error = NULL) {
            path_match(&c, &host, &leaf, lit(above[k]), &error);
            assert(error && !strcmp(error, "path above the root of its drive or share"));
        }
        for (unsigned k = 0; k < sizeof odd / sizeof *odd; k++, error = NULL) {
            path_match(&c, &host, &leaf, lit(odd[k]), &error);
            assert(error && !strcmp(error, "device name in a path"));
        }
        for (unsigned k = 0; k < sizeof many / sizeof *many; k++, error = NULL) {
            path_match(&c, &host, &leaf, lit(many[k]), &error);
            assert(error && !strcmp(error, "path begins with more than two slashes"));
        }
    }
    // C:/out/own leads to //known/c$/sub, which is C:/sub and also a folder on that server.
    tg_const *folder = (tg_const *)&CONSTANT(&p, 1);
    folder->text.len = 7;
    memcpy((char *)txt(&p, folder->text).s, "//known", 8);
    for (unsigned i = 0; i < 2; i++) {
        leaf.flags = TG_LF_RESOLVE | (i ? TG_LF_CLEAN : 0);
        assert(path_match(&c, &host, &leaf, lit("C:/out/own/x"), &error));
        assert(path_match(&c, &host, &leaf, lit("C:/out/own/../x"), &error));
        assert(!path_match(&c, &host, &leaf, lit("C:/out/a/../x"), &error) && !error);
    }
    // Elsewhere a Windows name is read twice. Too little memory is always an error, never a wrong answer.
    set->flags &= ~(uint32_t)TG_SET_WINDOWS;
    folder->text.len = 12;
    memcpy((char *)txt(&p, folder->text).s, "C:/safe/file", 13);
    host = (tg_host){.resolve = follow_link};
    assert(!parse_line("{\"cwd\":\"/out/link\"}"));
    const char *twice[] = {"C:\\safe\\a\\..\\file\\x", "C:\\safe\\file\\..\\x", "\\\\server\\share\\x"};
    size_t cap = c.arena_size;
    for (unsigned k = 0; k < 6; k++) {
        unsigned full = 0;
        leaf.flags = TG_LF_CLEAN | TG_LF_RESOLVE | TG_LF_MAKE_ABS | (k > 2 ? TG_LF_OUTSIDE : 0);
        for (c.arena_size = c.arena_used; c.arena_size < c.arena_used + 400; c.arena_size++, error = NULL) {
            bool fits = path_match(&c, &host, &leaf, lit(twice[k % 3]), &error);
            assert(error || fits == ((k % 3 == 0) == (k < 3)));
            full += error != NULL;
        }
        assert(full > 60 && full < 400);
    }
    c.arena_size = cap;
}
static void checksum(void) {
    uint8_t b[100];
    for (unsigned i = 0; i < 100; i++) b[i] = (uint8_t)(7 * i + 1);
    assert(tg_checksum(b, 0) == 0xd828a3543634b09cULL);
    assert(tg_checksum(b, 4) == 0x75cb83f3d78a8203ULL);
    assert(tg_checksum(b, 100) == 0x94c7659e1a5bff01ULL);
    // Unaligned input and zero padding at the block boundary (tests/fixture.py).
    assert(tg_checksum(b + 1, 31) == 0x737fd2c5ba5b3627ULL);
    assert(tg_checksum(b + 1, 32) == 0xe4e2fabd4e436232ULL);
    assert(tg_checksum(b + 1, 33) == 0x988b470174817e92ULL);
    assert(tg_checksum(b + 1, 64) == 0xf3d350f305fadcc7ULL);
    assert(tg_checksum(b + 1, 71) == 0x5f309b5803adb9f3ULL);
    uint8_t hash[32];
    tg_sha256("abc", 3, hash);
    assert(!memcmp(hash,
                   "\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23"
                   "\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad",
                   32));
    // Every length around the block size, hashed once more. The value is from Python's hashlib.
    uint8_t text[131], all[sizeof text * 32];
    for (unsigned n = 0; n < sizeof text; n++) {
        text[n] = (uint8_t)n;
        tg_sha256(text, n, all + 32 * n);
    }
    tg_sha256(all, sizeof all, hash);
    assert(!memcmp(hash,
                   "\xe5\xbb\xbe\xcd\x60\xc3\x63\x2a\x34\x55\xf4\x65\xbf\xd8\xb0\x79"
                   "\xc3\x0e\xf6\x08\xd2\xbc\xc3\x42\x27\xf4\xe5\x57\x30\x29\x02\x0e",
                   32));
}
int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *fp = fopen(argv[1], "rb");
    assert(fp);
    size_t n = fread(data, 1, sizeof data, fp);
    fclose(fp);
    checksum();
    assert(tg_open(&p, data + 1, n) == TG_E_FILE);
    assert(tg_open(&p, data, n - 1) == TG_E_FILE);
    assert(tg_open(&p, data, TG_MAX_FILE + 1) == TG_E_FILE);
    assert(!tg_open(&p, data, n));
    assert(tg_find_agent(&p, "none") == TG_NONE);
    json();
    limits();
    shell();
    work();
    paths();
}
