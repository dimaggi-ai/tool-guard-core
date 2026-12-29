#include "tg_engine.h"
#include <stdio.h>
#include <assert.h>
#include <math.h>
#include <string.h>
int main(void) {
    const char *bad[] = {"", "0x10", "1E+400", "0b1", "1__0", "_1", "1e", "+NaN", "0x.p1", "0x1p+_5", "1._5", "1_."};
    const char *good[] = {"1_000", "0x1p-2", "0x_1p0", "inf", "Infinity", "-inf",  "nan",
                          "+5",    ".5",     "5.",     "1e5", "0x.8p2",   "  3.0 "};
    const char *expected[] = {"1000", "0.25", "1", "+Inf", "+Inf", "-Inf", "NaN", "5", "0.5", "5", "100000", "2", "3"};
    double d;
    char b[40];
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++)
        assert(!tg_parse_number((const uint8_t *)bad[i], strlen(bad[i]), &d));
    for (unsigned i = 0; i < sizeof good / sizeof *good; i++) {
        assert(tg_parse_number((const uint8_t *)good[i], strlen(good[i]), &d));
        assert(tg_number_text(d, b) == strlen(expected[i]) && !strcmp(b, expected[i]));
    }
    while (scanf("%lf", &d) == 1) {
        tg_number_text(d, b);
        puts(b);
    }
}
