#ifndef TG_OS_H
#define TG_OS_H
#include "tg_hook.h"
#include "internal.h"

#define LOG_MAX (4u * 1024 * 1024)
#define LOCK_WAIT 5000000000u // ns for the hooks in front of this one; the time limit of the hook can end it earlier
typedef struct {
    intptr_t file, lock;
} journal;
void os_init(bool json);
void os_watch(void); // from now on the alarm and a crash let the call go on
void os_alarm(uint32_t ms);
uint64_t os_time(bool wall);
void *os_load(const char *path, size_t *n);
bool os_input(char *s, size_t cap, size_t *n);
bool os_output(bool err, const char *s, size_t n);
bool os_begin(journal *log, const char *path);
bool os_tail(journal log, char *data, size_t cap, size_t *len);
bool os_append(journal log, str line); // all of it or nothing
bool os_cut(journal log, size_t n);      // drops the last n bytes
void os_end(journal log);
size_t os_cwd(void *user, char *out, size_t cap);
size_t os_resolve(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found);
bool os_exec(const char *path, const char *const *names, uint32_t ms, str request, buf *reply); // names of its environment
const char *write_log(tg_call *c, const tg_result *r, str reason, uint64_t us, bool unreadable); // NULL or what went wrong
void hex_hash(str data, char out[65]);
int hook(const void *rules, size_t len, const char *agent, const char *msg, uint64_t start);
#endif
