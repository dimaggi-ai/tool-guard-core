/* tg_hook.h: the complete hook: read the call, decide, write the log, answer. Uses the operating system. */
#ifndef TG_HOOK_H
#define TG_HOOK_H

#include "tg_engine.h"

/* Reads one call from standard input and answers in the form that the agent program expects. Returns the exit code of
 * the process. `rules` as in tg_open. `rules` may be NULL: then `message` says why, and the call is blocked with the
 * failure answer of the agent program: JSON "deny" and exit code 0 for "antigravity", text on
 * standard error and exit code 2 for every other name. The same answer is used for a damaged file, a limit, a log that
 * cannot be written, the own alarm and a crash signal.
 * Used by the program tg-hook and, through the Rust binding, by `tg hook -policy ...`. */
int tg_hook_run(const void *rules, size_t len, const char *agent, const char *message);

/* The host functions of the operating system, also used by the Rust binding. */
extern const tg_host tg_os_host;

#endif
