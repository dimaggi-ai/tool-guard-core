#include "os.h"
#include <stdlib.h>

static int failed(const char **detail, size_t *length, const char *why) {
    *detail = why;
    *length = strlen(why);
    return -1;
}
// A plug-in that fails counts as a match; the log and the answer say why.
#define FAIL(why) return failed(detail, length, "plug-in failed: " why)
static int plugin(void *user, const tg_policy *p, uint32_t id, tg_call *c, const char **detail, size_t *length) {
    (void)user;
    const tg_plugin *g = AT(p, PLUGINS, tg_plugin) + id;
    const char *path = tg_str(p, g->path);
    size_t n;
    void *binary = os_load(path, &n);
    if (!binary) FAIL("its program cannot be read");
    char hash[65];
    hex_hash((str){binary, (uint32_t)n}, hash);
    free(binary);
    if (!equal_fold(lit(hash), txt(p, g->sha256))) FAIL("its program has changed since the rules were applied");
    // Render before using the unused arena as temporary request storage.
    EACH(i, g->fields) {
        for (unsigned j = c->first[IDX(p, i)]; j != TG_NONE; j = c->values[j].next) {
            uint32_t len;
            if (!tg_text_of(c, c->values + j, 0, &len)) FAIL("a field is too large");
        }
    }
    buf b = space(c);
    add(&b, "{\"tool_guard_plugin\":1,\"check\":\"");
    escape(&b, txt(p, g->name));
    add(&b, "\",\"settings\":");
    put(&b, txt(p, g->settings));
    add(&b, ",\"fields\":{");
    bool comma = false;
    EACH(i, g->fields) {
        unsigned f = IDX(p, i);
        if (!c->count[f]) continue;
        if (comma) byte(&b, ',');
        comma = true;
        byte(&b, '"');
        escape(&b, txt(p, AT(p, FIELDS, tg_field)[f].name));
        add(&b, "\":");
        if (c->count[f] > 1) byte(&b, '[');
        for (unsigned j = c->first[f]; j != TG_NONE; j = c->values[j].next) {
            if (j != c->first[f]) byte(&b, ',');
            tg_value *val = c->values + j;
            if (val->type == TG_T_TEXT) {
                byte(&b, '"');
                escape(&b, string_of(val));
                byte(&b, '"');
            } else if (val->type == TG_T_NULL) {
                add(&b, "null");
            } else if (val->type == TG_T_BOOL) {
                put(&b, string_of(val));
            } else if (val->raw && val->raw_len) {
                put(&b, (str){val->raw, val->raw_len});
            } else if (val->type == TG_T_NUMBER) {
                put(&b, string_of(val));
            } else {
                add(&b, "null");
            }
        }
        if (c->count[f] > 1) byte(&b, ']');
    }
    add(&b, "}}\n");
    if (b.n >= b.cap) FAIL("the fields are too large");
    buf reply = {b.s + b.n, 0, b.cap - b.n};
    if (reply.cap > g->max_output) reply.cap = (size_t)g->max_output + 1;
    const char *names[TG_MAX_ENV + 1] = {0};
    EACH(i, g->env) names[i - g->env.first] = tg_str(p, CONSTANT(p, i).text);
    if (!os_exec(path, names, g->time_ms, view(b), &reply)) FAIL("it took too long or ended with an error");
    const char *keys[] = {"match", "detail", NULL};
    tg_value v[2] = {{0}};
    if (!valid_utf8(view(reply)) || !plugin_reply(view(reply), keys, v) || v[0].type != TG_T_BOOL) FAIL("no valid answer");
    bool match = *v[0].raw == 't';
    if (v[1].type) {
        if (v[1].type != TG_T_TEXT) FAIL("no valid answer");
        buf d = {b.s, 0, b.n}; // over the request, the reply lies behind it
        if (!decode(&d, (str){v[1].raw, v[1].raw_len})) {
            // The detail can be longer than the request. Decode in place.
            d = (buf){reply.s, 0, reply.n};
            if (!decode(&d, (str){v[1].raw, v[1].raw_len})) FAIL("no valid answer");
            memmove(b.s, d.s, d.n);
            d.s = b.s;
        }
        if (!save(c, d)) FAIL("its answer is too large");
        *detail = d.s;
        *length = d.n;
    }
    return match;
}
const tg_host tg_os_host = {NULL, os_cwd, os_resolve, plugin};

static int failure(const char *agent, const char *msg, bool watch) {
    if (agent && !watch && !strcmp(agent, "antigravity")) {
        char line[4096];
        buf b = {line, 0, sizeof line};
        add(&b, "{\"decision\":\"deny\",\"reason\":\"");
        escape(&b, lit(msg));
        add(&b, "\"}\n");
        if (b.n > b.cap) {
            b.n = 0;
            add(&b, "{\"decision\":\"deny\",\"reason\":\"hook failed\"}\n");
        }
        return os_output(false, line, b.n) ? 0 : 2;
    }
    os_output(true, msg, strlen(msg));
    os_output(true, "\n", 1);
    return watch ? 0 : 2;
}
typedef struct {
    tg_call call;
    tg_result result;
    char input[TG_MAX_INPUT + 1], reason[TG_REASON_SIZE];
    _Alignas(max_align_t) char arena[TG_ARENA_SIZE];
} memory;
static int respond(memory *m, const tg_policy *p, const char *agent, uint32_t index, uint64_t start) {
    const tg_settings *s = &SET(p);
    tg_call *c = &m->call;
    tg_result *r = &m->result;
    size_t n = 0;
    bool watch = s->flags & TG_SET_WATCH, read = os_input(m->input, sizeof m->input, &n);
    start = os_time(false); // the log shows the time of the decision, not the wait for the input
    int err = read ? tg_read_call(c, p, index, m->input, n, m->arena, sizeof m->arena) : TG_E_LIMIT;
    if (err) {
        memset(c, 0, offsetof(tg_call, values));
        c->policy = p;
        c->agent = AT(p, AGENTS, tg_agent) + index;
        c->first = (uint32_t *)(void *)m->arena;
        memset(c->first, 255, TG_F_COUNT * sizeof *c->first);
        memset(r, 0, offsetof(tg_result, rule));
        r->primary = r->applied_primary = TG_NONE;
        r->decision = r->action = err == TG_E_JSON ? s->on_unreadable : TG_DENY;
        r->blocked = tg_error_text(err);
    } else tg_decide(p, c, &tg_os_host, s->caller_mode, r);
    if (watch && r->action >= TG_ASK) {
        r->mode = TG_SHADOW;
        r->action = TG_ACT_SHADOW;
    }
    uint64_t elapsed = (os_time(false) - start) / 1000;
    const char *problem = err == TG_E_JSON ? NULL : r->blocked;
    size_t len = tg_reason(p, r, m->reason, sizeof m->reason);
    if (len >= sizeof m->reason) {
        problem = "reason limit";
        r->decision = TG_DENY;
        r->action = watch ? TG_ACT_SHADOW : TG_DENY;
        strcpy(m->reason, problem);
        len = strlen(problem);
    }
    str reason = {(uint8_t *)m->reason, (uint32_t)len};
    if (s->log_path.len) {
        const char *why = write_log(c, r, reason, elapsed, !!err);
        if (why) {
            buf b = {m->reason, 0, sizeof m->reason - 1};
            add(&b, why);
            add(&b, ": ");
            put(&b, txt(p, s->log_path));
            m->reason[b.n < b.cap ? b.n : b.cap] = 0;
            if (s->flags & TG_SET_LOG_REQUIRED) problem = m->reason;
            else failure(NULL, m->reason, true);
        }
    } else if (s->flags & TG_SET_LOG_REQUIRED) problem = "missing audit log";
    if (problem) return failure(agent, problem, watch);
    const tg_answer *a = r->action == TG_DENY ? &c->agent->deny : r->action == TG_ASK ? &c->agent->ask : &c->agent->allow;
    if (a->flags & TG_AN_SILENT) return a->exit_code;
    len = tg_message(p, r, m->reason, sizeof m->reason);
    if (len >= sizeof m->reason) return failure(agent, "message limit", watch);
    buf b = {m->input, 0, sizeof m->input};
    put(&b, txt(p, a->head));
    str why = {(uint8_t *)m->reason, (uint32_t)len};
    if (a->flags & TG_AN_PLAIN) put(&b, why);
    else escape(&b, why);
    put(&b, txt(p, a->tail));
    if (b.n > b.cap) return failure(agent, "answer limit", watch);
    return os_output(a->flags & TG_AN_STDERR, b.s, b.n) ? (int)a->exit_code : 2;
}
int hook(const void *rules, size_t len, const char *agent, const char *message, uint64_t start) {
    tg_policy p;
    if (!rules || tg_open(&p, rules, len)) return failure(agent, !rules && message ? message : "invalid rules file", false);
    uint32_t i = tg_find_agent(&p, agent);
    if (i == TG_NONE) return failure(agent, "unknown agent", false);
    bool watch = SET(&p).flags & TG_SET_WATCH;
    if (watch) os_watch();
    unsigned ms = SET(&p).time_ms ? SET(&p).time_ms : 10000;
    uint64_t elapsed = (os_time(false) - start) / 1000000;
    if (elapsed >= ms) return failure(agent, "hook timed out", watch);
    os_alarm(ms - (uint32_t)elapsed);
    memory *m = malloc(sizeof *m);
    int result = m ? respond(m, &p, agent, i, start) : failure(agent, "hook memory limit", watch);
    os_alarm(0);
    free(m);
    return result;
}
int tg_hook_run(const void *rules, size_t len, const char *agent, const char *message) {
    uint64_t start = os_time(false);
    os_init(agent && !strcmp(agent, "antigravity"));
    os_alarm(10000);
    int result = hook(rules, len, agent, message, start);
    os_alarm(0);
    return result;
}
