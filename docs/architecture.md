# One call through Tool Guard

`tg apply` reads the installation settings and policy files. The Rust
compiler checks the YAML, runs the embedded tests and prepares `active.tgp`.
It opens the new file with the C engine before replacing the active copy.
`active.json` records sources, hashes, settings and rule changes for comparison.
The proxy prepares its own rules in memory. See the
[HTTP and log requirements](operating.md#proxy).

Cargo links the C [entry point](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/main.c) with the engine
for the `tg-hook` binary in release archives. The
[build script](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-hook/build.rs) compiles that entry point.

Keep write access to the installation restricted. A checksum alone cannot
authenticate the author. The [engine reference](engine.md) describes
the prepared file, decision order and hook replies.

## Decision

1. The hook reads one JSON object. The agent format maps its keys to fields.
2. The engine selects policies by scope and evaluates their enabled rules.
   It can ask the host for a working directory, link resolution or a plug-in.
3. The strongest match sets `decision`. `action_taken` accounts for shadow
   mode. System protections still apply in ordinary shadow mode.
4. The hook writes its log record and replies in the agent's format.
   The proxy instead returns an HTTP response to the caller.

The [hook log](engine.md#hook-audit-record) links each call to the previous
record. Store a trusted tail hash separately to check for missing records
at the end. See [verification and export](audit-export.md).

## Embed the C engine

Save this as `check.c`. It reads a prepared file on standard input and
prints the outcome of a refund request. This policy needs no host callbacks.
For file checks and plug-ins supply the callbacks in
[tg_host](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/include/tg_engine.h). The caller handles logging.

```c
#include <stdio.h>
#include "tg_engine.h"

static _Alignas(8) unsigned char rules[TG_MAX_FILE];
static unsigned char arena[TG_ARENA_SIZE];
static tg_call call;
static tg_result result;
static char reason[TG_REASON_SIZE];

int main(void) {
    const char json[] =
        "{\"tool_name\":\"issue_refund\",\"parameters\":{\"amount\":600}}";
    tg_policy policy;
    tg_host host = {0};
    size_t n = fread(rules, 1, sizeof rules, stdin);
    if (getchar() != EOF || ferror(stdin) || tg_open(&policy, rules, n) != TG_OK)
        return 1;
    uint32_t agent = tg_find_agent(&policy, "envelope");
    if (agent == TG_NONE ||
        tg_read_call(&call, &policy, agent, json, sizeof json - 1,
                     arena, sizeof arena) != TG_OK)
        return 1;
    tg_decide(&policy, &call, &host, TG_ENFORCE, &result);
    tg_reason(&policy, &result, reason, sizeof reason);
    puts(reason);
    return result.blocked ? 1 : 0;
}
```

After the [source build](../README.md#build-from-source), run these commands
from the repository root with `bin` on your PATH.

```sh
tg compile -o refund.tgp policies/refund_cap.yaml
cc -std=c11 -Iengine/include check.c engine/build/libtgengine.a -lm -o check
./check < refund.tgp
```

```text
Denied by: [rule-amount-cap] Single refund amount limit (effect: deny)
```

Use `result.action` to decide what may run. The example exits zero after
a completed decision, including a denial. Keep the aligned rule bytes
unchanged while the policy is open. Threads can share a policy. Give each
thread its own call, arena and result. Keep the JSON alive until the result
has been used.
