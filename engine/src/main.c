#include "os.h"
#include <stdlib.h>

int main(int argc, char **argv) {
    uint64_t start = os_time(false);
    const char *selected = NULL;
    for (int i = 1; i + 1 < argc; i += 2)
        if (!strcmp(argv[i], "-agent")) {
            selected = argv[i + 1];
            break;
        }
    os_init(selected && !strcmp(selected, "antigravity"));
    os_alarm(10000);
    const char *path = NULL, *agent = NULL;
    if (argc < 5 || !(argc & 1)) return hook(NULL, 0, selected, "usage: tg-hook -rules FILE -agent NAME", start);
    for (int i = 1; i < argc; i += 2) {
        if (!strcmp(argv[i], "-rules") && !path) path = argv[i + 1];
        else if (!strcmp(argv[i], "-agent") && !agent) agent = argv[i + 1];
        else return hook(NULL, 0, selected, "invalid argument", start);
    }
    size_t n = 0;
    void *rules = path && agent ? os_load(path, &n) : NULL;
    int code = hook(rules, n, agent, "cannot read rules", start);
    free(rules);
    return code;
}
