/* tg_engine.h: the deciding part of Tool Guard as a C library.
 *
 * No input or output, no memory allocation, no global state, no recursion. The caller owns all memory. Several threads
 * may use one opened tg_policy at the same time, each with its own tg_call and tg_result.
 * Per thread, allocate sizeof(tg_call) + sizeof(tg_result) and TG_ARENA_SIZE bytes outside the stack.
 * Allow 128 KiB of stack plus the caller and host callbacks. No library frame exceeds 32 KiB in the lint build.
 * Everything that can go wrong inside a decision ends in "blocked", never in "allowed". */
#ifndef TG_ENGINE_H
#define TG_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include "tg_format.h"

#define TG_MAX_INPUT (1024u * 1024u)  /* bytes of one call */
#define TG_MAX_DEPTH 512u             /* nesting of the input */
#define TG_MAX_VALUES 16384u          /* values of all fields of one call together */
#define TG_MAX_WORK 400000000u        /* steps of the second pattern method for one call, about one second */
#define TG_ARENA_SIZE (8u * 1024u * 1024u) /* includes temporary tables; exhaustion blocks */
#define TG_REASON_SIZE 65536u

enum tg_error {
    TG_OK = 0,
    TG_E_FILE,       /* not a rules file of this format, damaged, or outside of a limit */
    TG_E_AGENT,      /* the file has no agent program of this name */
    TG_E_JSON,       /* the input is not valid JSON or not an object */
    TG_E_SIZE,       /* the input is larger than TG_MAX_INPUT */
    TG_E_LIMIT       /* the input reaches a limit of the engine: always a block */
};
const char *tg_error_text(int error);

/* A rules file that was checked completely. It points into the bytes of the caller. */
typedef struct {
    const uint8_t *base;
    uint32_t size, max_prog;
    const void *sec[TG_S_COUNT];
    uint32_t count[TG_S_COUNT];
    uint8_t tool_keys[TG_MAX_TOOLS]; /* one filter byte per alias, in file order */
} tg_policy;

/* Checks every offset, index, number and table of the file, so that no later function has to. `bytes` must start at a
 * multiple of 8 and stay unchanged as long as `p` is used. */
int tg_open(tg_policy *p, const void *bytes, size_t len);
const char *tg_str(const tg_policy *p, tg_text t);
/* Index of the agent program, or TG_NONE. */
uint32_t tg_find_agent(const tg_policy *p, const char *name);

enum {
    TG_V_BAD_NUMBER = 1, /* a number that a double cannot hold, such as 1E+400 */
    TG_V_JOINED = 2,     /* made by TG_X_JOIN */
    TG_V_BAD_AMOUNT = 4, /* TG_X_AMOUNT: no amount could be read, the value is 1e18 */
    TG_V_BYTES = 8       /* the text is not valid UTF-8; raw = the text for patterns, with U+FFFD for every damaged byte */
};
typedef struct {
    uint8_t type;            /* TG_T_* */
    uint8_t flags;           /* TG_V_* */
    uint32_t next;           /* next value of the same field, TG_NONE = last */
    const uint8_t *raw;      /* the value in the input */
    uint32_t raw_len;
    const uint8_t *text;     /* decoded text, set when it is first needed */
    uint32_t text_len;
    double num;
} tg_value;

/* One call. Large: keep it in static or allocated memory. The members are for the engine. */
typedef struct {
    const tg_policy *policy;
    const tg_agent *agent;
    uint32_t *first, *last, *count;
    tg_value values[TG_MAX_VALUES];
    uint32_t used_values;
    uint8_t *arena;
    size_t arena_size, arena_used;
} tg_call;

/* Reads one call. `json` and `arena` must stay unchanged until the result was used. Returns TG_OK, TG_E_JSON, TG_E_SIZE
 * or TG_E_LIMIT. */
int tg_read_call(tg_call *c, const tg_policy *p, uint32_t agent, const void *json, size_t len, void *arena, size_t arena_size);

enum { TG_PATH_MISSING = 1,     /* a part of the path does not exist yet or cannot be opened */
       TG_PATH_LINK = 2 };      /* the path leads over a link; not known on Windows */

/* What the engine asks its host for. Every member may be NULL: then the question counts as failed.
 * cwd and resolve return at least cap on buffer exhaustion. A successful length excludes the terminating zero. */
typedef struct {
    void *user;
    /* Current folder, absolute, without a slash at the end. Returns the length, 0 = unknown. */
    size_t (*cwd)(void *user, char *out, size_t cap);
    /* Follows all links of an absolute path as the system does: "link/.." is the folder above the place that the link
     * leads to. What does not exist yet, or cannot be opened, stays as written. Adds TG_PATH_* to *found.
     * Returns the length, 0 = too many links. */
    size_t (*resolve)(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found);
    /* Asks a plug-in. Returns 0 = does not match, 1 = matches, anything else = error (counts as a match).
     * *detail may be set to a text that stays valid until the result was used. */
    int (*plugin)(void *user, const tg_policy *p, uint32_t plugin, tg_call *c, const char **detail, size_t *detail_len);
} tg_host;

typedef struct {
    uint32_t rule;
    uint8_t matched, applied;
    const char *detail;      /* not ended by a zero byte */
    uint32_t detail_len;
} tg_rule_result;

enum { TG_ACT_SHADOW = 5 };  /* action "allowed_shadow" */
typedef struct {
    uint8_t decision;        /* TG_ALLOW .. TG_DENY: strongest effect of all rules that match */
    uint8_t action;          /* TG_ALLOW .. TG_DENY, TG_ACT_SHADOW */
    uint8_t mode;            /* TG_ENFORCE or TG_SHADOW */
    uint8_t near_miss;
    const char *blocked;     /* not NULL: a limit was reached; decision and action are TG_DENY and there are no rules */
    uint32_t policies, rules, triggered; /* policies that apply, rules that were evaluated, rules that match */
    uint32_t primary, applied_primary;   /* index into rule[], TG_NONE = none */
    uint32_t count;
    tg_rule_result *rule; /* count entries in the call arena */
} tg_result;

/* Decides. The same input gives the same result, apart from links, folders and plug-ins. */
void tg_decide(const tg_policy *p, tg_call *c, const tg_host *host, uint32_t caller_mode, tg_result *r);

/* The explanation for the log ("Denied by: [rule] name (effect: deny); ..."), exactly as in 0.8.1.
 * Returns the full length; writes at most cap - 1 bytes and a zero byte. */
size_t tg_reason(const tg_policy *p, const tg_result *r, char *out, size_t cap);
/* The text for the person or the agent: the citation of the rule that decided, otherwise the explanation. */
size_t tg_message(const tg_policy *p, const tg_result *r, char *out, size_t cap);

/* Text of a value as the rules see it: form 0 = as in 0.8.1, form 1 = lists and objects as their simple parts with
 * blanks between them. Returns NULL when the arena is full. */
const uint8_t *tg_text_of(tg_call *c, tg_value *v, int form, uint32_t *len);
/* The values of a field after its transform and default. Returns the first value or TG_NONE. */
uint32_t tg_field_values(tg_call *c, uint32_t field);

/* ---- helpers that other parts use too ---- */
void tg_sha256(const void *data, size_t len, uint8_t out[32]);
/* Shortest text of a double as Go prints it with %v. Returns the length (at most 32). */
size_t tg_number_text(double v, char out[40]);
/* Number as Go strconv.ParseFloat after strings.TrimSpace accepts it. */
bool tg_parse_number(const uint8_t *text, size_t len, double *out);

#endif
