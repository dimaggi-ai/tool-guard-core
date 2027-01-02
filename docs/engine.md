# Engine reference

The compiler decides which checks to include. The C library executes
them against a JSON object. A host supplies any operating system access.

## Ownership

- [tg-policy](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-policy/src/compile/mod.rs) turns YAML, installation
  settings and [agent definitions](https://github.com/dimaggi-ai/tool-guard-core/tree/v0.9.0/crates/tg-policy/agents) into bytes.
  The CLI writes a prepared file or passes the bytes directly to the binding.
- [tg-engine](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-engine/src/lib.rs) owns an aligned copy for Rust.
  The proxy keeps this engine in memory. [tg-audit](https://github.com/dimaggi-ai/tool-guard-core/tree/v0.9.0/crates/tg-audit/src)
  handles proxy records, verification and export.
- The library in [engine/src](https://github.com/dimaggi-ai/tool-guard-core/tree/v0.9.0/engine/src) does no I/O. It uses caller
  storage and automatic variables, with no heap allocation, recursion or
  writable global state. The hook adds process I/O, a timer, plug-in
  execution and an audit writer. Its platform adapters are `os_posix.c`
  and `os_win.c`.

## Prepared rules file

[tg_format.h](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/include/tg_format.h) defines format 2. Each word is
a little-endian unsigned 32-bit integer. `TG_NONE` is 0xffffffff.
The file length and section offsets are multiples of four bytes.

| Header word | Member | Meaning |
| --- | --- | --- |
| 0 | magic | `TGP2`, 0x32504754 |
| 1 | format | 2 |
| 2 | total_size | File length in bytes |
| 3 | flags | Zero |
| 4..11 | digest | SHA-256 over the file with digest and checksum zeroed |
| 12..13 | checksum | `tg_checksum` over bytes after the header, low word first |
| 14..49 | section | 18 pairs of byte offset from file start and count |

The header occupies 50 words. Sections can appear in any physical order.
The directory order below is fixed. Counts measure records except in the
two byte sections. A text reference occupies two words, offset in STRINGS
and byte length excluding the required trailing zero. A range occupies two
words, first index and count. An embedded `tg_answer` occupies six words,
two text references (`head` and `tail`), flags and exit code.

| Index | Section | Record | Words | Members in order |
| --- | --- | --- | ---: | --- |
| 0 | TG_S_STRINGS | bytes | - | UTF-8 texts |
| 1 | TG_S_DATA | bytes | - | Pattern tables and final-state bits |
| 2 | TG_S_SETTINGS | tg_settings | 10 | engine, policy_hash, log_path, flags, caller_mode, on_unreadable, time_ms |
| 3 | TG_S_POLICIES | tg_policy_rec | 19 | id, name, version, mode, flags, tools, groups, orgs, agents, rules, scans |
| 4 | TG_S_RULES | tg_rule_rec | 18 | id, name, excerpt, response, log_head, log_mid, log_citation, policy, effect, code |
| 5 | TG_S_CODE | tg_step | 2 | op, arg |
| 6 | TG_S_LEAVES | tg_leaf | 7 | kind, field, a, b, flags, detail |
| 7 | TG_S_FIELDS | tg_field | 5 | name, transform, arg, dflt |
| 8 | TG_S_NODES | tg_node | 7 | key, flags, child, next, fields |
| 9 | TG_S_CONSTS | tg_const | 6 | text, num (two words), is_num, type |
| 10 | TG_S_INDEXES | uint32_t | 1 | Field index or code point |
| 11 | TG_S_SCANS | tg_scan | 3 | field, kind, index |
| 12 | TG_S_TABLES | tg_table | 6 | data, last, states, classes, stride, start |
| 13 | TG_S_PROGS | tg_prog | 4 | insts, start, anchored |
| 14 | TG_S_INSTS | tg_inst | 4 | op, a, b, next |
| 15 | TG_S_PLUGINS | tg_plugin | 14 | name, path, sha256, settings, fields, env, time_ms, max_output |
| 16 | TG_S_TOOLS | tg_tool | 6 | native, tool, group |
| 17 | TG_S_AGENTS | tg_agent | 34 | name, agent_id, session_id, org_id, default_tool, default_group, tools, root, flags, allow, ask, deny |

Policy scope ranges and plug-in environment names refer to CONSTS.
Node and plug-in field ranges refer to INDEXES. An agent owns a range
of TOOLS and points to a root node. Its last three members are answers.

### Validation

[`tg_open`](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/open.c) checks alignment, header identity, length,
section bounds, overlap and checksum before exposing a policy. It requires
one settings record, at least eight fixed fields and `envelope` at agent
index zero. The [Rust reader](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-policy/src/format.rs) also
checks the digest. Neither checksum establishes who wrote the file.

The reader checks UTF-8, text boundaries and terminators, references,
flag values, plug-in settings and agent names. Child and sibling links
point forward. Policy ranges partition the rules and scans in order.
Scans are sorted by field within a policy. A rule can only use its own
policy's scans. Jumps stay within the rule or land at its end. Table
transitions and program branches must have valid destinations.

### Limits

| Constant | Value | Unit |
| --- | ---: | --- |
| TG_MAX_FILE | 67108864 | File bytes |
| TG_MAX_POLICIES | 4096 | Policies including system policies |
| TG_MAX_RULES | 65536 | Enabled rules |
| TG_MAX_FIELDS | 4096 | Fields including fixed fields |
| TG_MAX_NODES | 65535 | Input nodes |
| TG_MAX_SCANS | 65536 | Scans, tables or programs per section |
| TG_MAX_LEAVES | 1048576 | Condition leaves |
| TG_MAX_CODE | 1048576 | Condition steps |
| TG_MAX_CONSTS | 1048576 | Constants |
| TG_MAX_INDEXES | 1048576 | Field references and code points |
| TG_MAX_STATES | 60000 | States per table |
| TG_MAX_INSTS | 1048576 | Pattern instructions in total |
| TG_MAX_PROG | 262144 | Instructions per program |
| TG_MAX_PLUGINS | 64 | Plug-in records |
| TG_MAX_ENV | 32 | Environment names per plug-in |
| TG_MAX_AGENTS | 16 | Agent formats |
| TG_MAX_TOOLS | 1024 | Tool mappings |
| TG_MAX_INPUT | 1048576 | JSON bytes per call |
| TG_MAX_DEPTH | 512 | JSON nesting levels |
| TG_MAX_VALUES | 16384 | Stored values per call |
| TG_MAX_WORK | 400000000 | Pattern program steps per call |
| TG_ARENA_SIZE | 8388608 | Caller arena bytes |
| TG_REASON_SIZE | 65536 | Reason buffer bytes |

## Decision order

The compiler emits approved system policies first and approved user
policies second. Each set has a stable ascending priority order. Zero
sorts as 100. Rules keep file order. The [policy language](creating-policies.md)
defines scope and operators.

[decide.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/decide.c) visits every enabled rule in scope.
The strongest matching effect sets `decision`. In increasing order the
effects are `TG_ALLOW`, `TG_FLAG`, `TG_ASK` and `TG_DENY`. The first
match at the winning strength supplies the primary rule. No match allows.

`TG_POL_SYSTEM` forces enforcement. An enforced flag, ask or denial sets
the action even when the caller selects shadow mode. Otherwise a shadow
caller or a matching shadow rule makes an ask or denial `TG_ACT_SHADOW`.
A matching shadow ask or denial sets `near_miss`. The applied primary
rule can differ from the primary rule.

`TG_SET_WATCH` makes the hook observe calls. The compiler clears the
system and required-log flags, sets every policy and the caller to shadow
and selects allow for unreadable input. The hook can only honor watch
after opening the file and finding the agent.

### Conditions

A program keeps one boolean. TRUE, FALSE and LEAF set it. NOT flips it.
JF and JT skip the next `arg` steps on false and true respectively.
This implements short-circuit evaluation without a stack.

A value test succeeds on any matching value. `TG_LF_NOT_EACH` inverts
each test before combining results. A missing field has no successful
value test. Negating the entire test therefore succeeds. COUNT checks
the whole field. CMP_FIELD uses the first value of the other field and
fails if that field is absent. A failed leaf clears the detail text.

A plug-in callback returns zero for no match and one for a match.
Any other result counts as a match. The engine caches the result and
detail by plug-in index across both passes of the same decision.
See the [plug-in protocol](plugins.md).

A limit interrupts evaluation even inside NOT. The engine clears partial
results, sets both decision and action to deny and supplies `blocked`.
An incomplete check cannot establish permission.

## Input and values

[json.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/json.c) follows the selected node tree. A node
binds one input location to zero or more fields. `TG_N_FOLD` enables
case folding. `TG_N_EACH` visits every array element and `TG_N_FIRST`
selects only the first. Shifting flags right by `TG_N_TYPES` yields
the accepted type mask. Zero accepts any type.

A repeated member replaces the earlier value, including an entire
`parameters`, `context.agent_supplied` or `tool_input` object. For nodes
with `TG_N_MERGE`, repeated objects keep omitted members. These include
`context`, `context.verified`, `context.session_state` and `integrity`.
Repeated members inside a list or an object that a rule reads as text all
stay in the text.
Array elements have distinct parents. In typed fields, null leaves the
previous value except for lists and nullable objects. Null clears
`integrity` and the verified groups `agent_budget`, `agent_velocity` and
`justification`. A non-null value outside the mask makes the input unreadable.

The [case tables](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/case.inc) use Unicode 17.0.0 for simple
lowercase conversion and folding. Regular expressions use Unicode 15.0.0,
as in 0.8.1, for classes such as `\p{Greek}` and for `(?i)`.

The first fields are tool, group, agent, session, organization, envelope,
working directory and amount. The host can supply the current directory.
A field may have a default constant. `TG_X_NONE` keeps the input.
`TG_X_WHOLE` requires an integer spelling within signed 64-bit range.
The engine checks only fields that an active rule reads.
`TG_X_JOIN` separates values with the ASCII character in `arg`. `TG_X_AMOUNT`
normalizes amounts and marks invalid input with `TG_V_BAD_AMOUNT`.
`TG_X_WRITES` and `TG_X_MARKED` collect file targets.

[value.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/value.c) decodes strings and renders booleans
as lowercase text and null as `<nil>`. Numbers use round-trip digits
and exponent notation outside decimal exponents -4 through 5.
Comparisons use numbers when both operands parse numerically. Otherwise
equality compares bytes and ordering tests match.

Lists render as `[a b]` and objects as `map[k:v]` in input order.
When a test reads composite text, the engine can repeat evaluation with
keys and values separated by spaces. It prefers denial over review over
other actions, then the stronger decision. A tie keeps the first pass.

### Pattern scans

[scan.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/scan.c) maps each byte through a 256-byte class
map at `data`, then indexes a row of 16-bit next states. The row stride
is a power of two up to 256. State zero rejects and state one accepts.
Both are terminal. The bitmap at offset `last` supplies end-of-text
results. Adjacent tables can share a pass over one field.

A program advances active instructions together, one Unicode code point at a
time. RANGE accepts code points from `a` through `b`. SET searches `b`
sorted, disjoint pairs of inclusive bounds starting at INDEXES[`a`]. SPLIT
branches, LOOK tests a boundary, MATCH succeeds and FAIL stops that branch.
The work counter spans both decision passes. The start of a program counts
as one step. Characters that cannot begin a match cost one step per four,
rounded up. Quick compilation uses programs for all patterns.

An invalid UTF-8 byte counts as U+FFFD in tables and programs. Only the
working directory and the file targets of a shell text can contain one.
`TG_V_BYTES` marks such a value, and its `raw` member then holds the text
for patterns.

## Paths and shell text

[path.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/path.c) can compare three forms of a target.

1. The written path, optionally made absolute (`TG_LF_MAKE_ABS`) and
   cleaned (`TG_LF_CLEAN`).
2. The cleaned absolute path after the host follows links (`TG_LF_RESOLVE`).
3. The host's resolution of the original absolute spelling when cleaning
   is disabled or the path contains a parent component.

A prefix ends at a component boundary. `TG_LF_OUTSIDE` matches if any
form lies outside all listed prefixes. This check uses the configured
prefixes as written. `TG_LF_ABS_ONLY` restricts the check to absolute
paths. `TG_LF_FAIL_FITS` can count a missing or unresolved path as a hit.
`flags >> TG_LF_OPEN_SHIFT` gives the number of open parts at the start of
the prefix list. A form below an open part does not match a later prefix.
Links in the place of an open part are not followed.
`TG_SET_WINDOWS` selects Windows separators and ignores letter case. If
Git Bash and other programs can read a path differently, both readings
are compared. A Git Bash name above the root of its drive or share blocks
the call. So does a path that begins with more than two slashes.
`TG_SET_FOLD`, used on macOS, ignores letter case. Open parts and allowed
folders must be spelled as written in the policy or as stored on the disk.
See [path resolution](creating-policies.md#path-resolution) for host limits.

[shell.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/shell.c) queues nested text instead of recursing.
It stores an unknown target as null with the original word. See
[shell write detection](creating-policies.md#shell-write-detection)
for the supported forms and limits.

## Library lifecycle

1. Keep the file bytes unchanged at an eight-byte aligned address.
   Call `tg_open` once. Share the resulting `tg_policy` across threads.
2. Resolve the agent with `tg_find_agent`. Reject `TG_NONE`.
3. Give each thread its own `tg_call`, arena and `tg_result`. Keep large
   buffers off the stack. Check `tg_read_call` for `TG_OK` before deciding.
4. Call `tg_decide` with a `tg_host` and caller mode. Keep JSON, arena
   and callback detail storage alive until the result has been consumed.
5. Use `tg_reason` for a log explanation and `tg_message` for the agent.
   Both return the full length excluding the terminator. A return at least
   as large as the capacity means truncation.

Allow 128 KiB of stack for the library plus space for the caller and
host callbacks. Temporary tables grow down from the high end of the
caller's arena. Saved values grow up from the low end.
The library bounds program work. The hook enforces elapsed time.

See the [C example](architecture.md#embed-the-c-engine) and
[public declarations](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/include/tg_engine.h).

## Hook replies

Each cell gives output and process exit code for a normal installation.
JSON goes to standard output. Error text goes to standard error.
Flags and shadow allowances use the allow reply.

| Agent | Allow | Ask | Deny | Failure |
| --- | --- | --- | --- | --- |
| claude | Silent 0 or JSON allow 0 with approve | JSON ask 0 | JSON deny 0 | Error text 2 |
| codex | Silent 0 | Error text 2 | Error text 2 | Error text 2 |
| antigravity | JSON allow 0 | JSON deny 0 or JSON ask 0 with ask enabled | JSON deny 0 | JSON deny 0 |
| compat | JSON allow 0 | JSON ask 0 | JSON deny 0 | Error text 2 |
| envelope | Silent 0 | Silent 0 | Silent 0 | Error text 2 |

`envelope` is for library calls. Use the result object for its action.
`compat` describes the C entry point. The [CLI wrapper](cli-reference.md)
has its own error handling. `TG_AG_KEEP_NAME` preserves envelope names.
`TG_AN_SILENT` suppresses output, `TG_AN_STDERR` redirects it and
`TG_AN_PLAIN` inserts unescaped text between the answer fragments.

The failure column covers invalid rules, limits and required log errors.
SIGTERM, SIGINT, handled crashes and timer expiry also trigger that
reply. On Unix this includes SIGHUP. Once watch is active, the hook
allows the call and exits zero for these events.
An output write failure returns 2.
Malformed JSON uses `on_unreadable`. The timer includes startup.
A zero file timeout selects 10000 ms. With no arguments the hook prints
`usage: tg-hook -rules FILE -agent NAME` to standard error and exits 2.

## Hook audit record

[log.c](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/src/log.c) writes one JSON line. The v2 record includes
trace and envelope IDs, UTC timestamp, organization, agent, session,
turn, tool and group, amount and parse status, decision, action, reason,
mode, counts, rule results, citations, suggested response and near miss.
It also carries escalation and signing fields, engine and schema versions,
policy set hash, elapsed time, `previous_trace_hash` and `trace_hash`.

`rule_results` keeps matches and the first rule of each nonempty in-scope
policy with no match. `applied_rule_results` keeps applied rules only.
The writer computes SHA-256 over canonical JSON with an empty trace hash,
amount bits and elapsed microseconds. The stored line uses `amount` and
`evaluation_duration_ms`. The first previous hash is empty.

The record limit is 4 MiB. The hook checks the last record and syncs
the append before replying. If 0.7 or earlier wrote that record, the hook
checks only its form. See [locking and recovery](operating.md#when-the-log-cannot-be-written)
and [full chain verification](audit-export.md).

## Changing the format

Change the header and [Rust format constants](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-policy/src/format.rs)
together. Bump the format for incompatible layouts. Update serialization,
both validators and the C consumers. Update [ffi.rs](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-engine/src/ffi.rs)
when constants or C structures used by Rust change. Keep the [binding](https://github.com/dimaggi-ai/tool-guard-core/tree/v0.9.0/crates/tg-engine/src)
and [fixture writer](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/tests/fixture.py) in sync. Recompile the
policies before giving a new format to a hook.

Run the [compiler tests](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-policy/tests/compiler_tests.rs) for
checksums, corrupt records and both pattern methods. The [binding tests](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-engine/tests/engine_tests.rs)
check layout and concurrent decisions. The [C tests](https://github.com/dimaggi-ai/tool-guard-core/tree/v0.9.0/engine/tests)
exercise opening, values and limits. The [golden replay](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-policy/tests/golden.rs)
checks observable decisions.
