# Command reference

Use `tg -h`, `tg --help` or `tg help` for the list. Add `-h` to a
command for its flags. `tg version`, `tg -version` and `tg --version`
print the build. Put flags before file arguments and after an agent name.

## Policies and calls

`evaluate`, `simulate`, `coverage` and `hook` take either `-policy FILE`
or `-policy-dir DIR`. They also accept repeated `-plugin NAME=PATH`
registrations, as do `compile` and `benchmark`. `-mode` selects
`enforcement` or `shadow` where shown.

| Command | Options and arguments | Result |
| --- | --- | --- |
| `tg evaluate` | `-call FILE`, `-mode` | One JSON decision. |
| `tg simulate` | `-calls FILE`, `-mode`, `-examples N`, `-json`, `-fail-on-deny` | Replay JSON Lines. The last flag also rejects empty or malformed input. |
| `tg coverage` | `-calls FILE`, `-json`, `-min-coverage PERCENT`, `-top-gaps N` | Count governed calls and list uncovered tools. Accepts traces too. |
| `tg lint` | `-policy FILE` | JSON findings. |
| `tg test` | `FILE...` | Run each file's embedded cases. |
| `tg benchmark` | `-trials N` | Time synthetic calls. Default 10,000. |
| `tg compile` | `-o FILE POLICY...` | Write a prepared rules file. |

Use `-calls -` for standard input. Version 2 lint reports unused lists
and patterns and notes a missing test suite. Compile options include `-quick` for
faster preparation, `-shadow` for shadow caller mode, `-watch` for watch
mode, `-compat` for compatibility lists, `-home DIR` for tilde expansion
and `-dump` for section details. `-protect-path PATH` repeats.
`-unknown-tools-deny` requires an explicitly named tool in an approved
enforcement policy.

## Installation

`AGENT` is `claude`, `codex` or `antigravity`. `-config FILE` selects
agent settings. `-dir DIR` selects the installation folder.
Commands with `-apply` preview changes until you supply that flag.

| Command | Arguments and flags | Purpose |
| --- | --- | --- |
| `tg protect` | `AGENT -apply -config FILE -dir DIR -policy FILE -tg FILE` | Register a hook. `-tg` locates the executable beside `tg-hook`. |
| `tg unprotect` | `AGENT -apply -config FILE` | Remove the managed entry. |
| `tg status` | `[AGENT] -config FILE -dir DIR` | Check local installation state. |
| `tg upgrade` | `[claude] -apply -config FILE -policy PATH -undo` | Migrate an old entry or restore it with `-undo`. `-policy` names a reviewed file or folder that replaces the old policy. |
| `tg apply` | `-dir DIR -dry-run` | Check, test and activate changes. `-dry-run` only previews. |
| `tg rollback` | `-dir DIR` | Restore previous rules, even if the active file is missing or damaged. |

`tg status` runs the installed `tg-hook` with temporary rules and checks
for a denial within two seconds. The test writes no audit record.
`audit_path` names the log in the active rules.

`tg-hook` needs `-agent NAME` and `-rules FILE`. It reads one agent call
from standard input. `tg hook` is the compatibility command. It takes
`-mode`, `-agent-id NAME`, `-audit-log FILE`, `-fail-closed`,
`-fail-closed-tools LIST` and the protection flags below. Use comma-separated
tool names. `-fail-closed` denies on load errors, and the list limits
selective failure handling to named tools. A removed check, a missing
plug-in registration and a policy or call above a
[size limit](creating-policies.md#size-limits) produce a denial even
without these flags. If every loaded policy has `mode: shadow`, they do so
only if a fail-closed or protection flag is set.
The compatibility command prepares policies in memory on each call
and explicitly approves allowed calls.

## Audit

`tg verify` and `tg export` take `-file FILE`. Export accepts `-format jsonl`,
`-since TIME`, `-until TIME`, `-policy ID` and `-action ACTION`.
See [filter rules](audit-export.md).

## tg-proxy

Use `tg-proxy -h` for defaults and `-version` for the build.

| Flags | Values | Purpose |
| --- | --- | --- |
| `-listen`, `-policy-dir` | `host:port`, folder | Defaults to `:9090` and `./policies`. |
| `-default-mode`, `-fail-closed` | `enforcement` or `shadow`, boolean | Deny on an empty set by default. |
| `-max-envelope-depth` | integer | JSON nesting limit, default 32. |
| `-plugin` | `NAME=PATH` | Repeat for additional programs. |
| `-protect-path`, `-protect-paths` | repeated path or comma list | Deny writes to these prefixes. |
| `-protect-self`, `-unknown-tools-deny` | booleans | Protect installation paths or reject unnamed tools. |
| `-audit-log`, `-audit-rotate-bytes` | file, bytes | Default `./decisions.jsonl`. Zero disables rotation. |
| `-audit-sync-mode`, `-audit-sync-every` | `every`, `interval` or `none`, integer | Sync each record by default. Interval defaults to 100 records. |
| `-approver-token-file`, `-approver-token` | file or token | Choose one for approval requests. Prefer the file. |
| `-escalation-default-timeout-min` | minutes | Default 15. |
| `-rate-limit-rps`, `-rate-limit-burst` | numbers | Requests per second per key and burst capacity. Zero rate disables limiting. |
| `-rate-limit-key-by`, `-velocity-key-by` | `agent_id`, `session_id` or `org_id` | Choose each grouping independently. |
| `-velocity-track` | boolean | Track monetary activity over one and 24 hours. |

`-tools-yaml` is retired. Use SQL policy files.
`llm-classify` takes no flags. It reads a [plug-in request](plugins.md).

## Exit codes

- `tg` normally returns 0 on success, 1 on an operational error and 2 for usage.
- `evaluate` returns 3 for denial and 4 for escalation. `status` returns 3
  for a disabled or failing hook, a limited matcher, invalid or mismatched
  rules, watch mode, a redirected log link or no enabled rule in an approved
  enforcement policy. Source edits alone set `needs_apply` and leave protection
  unchanged. `test` and `apply` return 3 on failed
  cases. `simulate` with `-fail-on-deny` and `coverage` below the requested
  minimum also return 3. A broken chain gives `verify` code 5. Lint errors give 6.
- `tg hook` reports decisions in JSON with code 0. `tg-hook` can deny with
  JSON and 0 for Claude or Antigravity. Codex receives 2 for denial or review.
  Hook failures use 2 except for Antigravity, which receives JSON denial and 0.
- `tg-proxy` returns 0 on normal shutdown, 1 on startup failure and 2 for
  usage errors. `llm-classify` returns 0 with a JSON match even on input errors.

For a help check, extract verb names from the indented lines of `tg -h`.
Compare flag names from each verb's help and proxy help with this page.
Check `tg hook` against its parser too. Its help omits `-audit-log`.
The standalone hook and classifier have no help mode.
