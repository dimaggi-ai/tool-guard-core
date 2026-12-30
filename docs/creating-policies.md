# Write a policy

Start with the [tested example](../README.md#write-a-rule). Use one YAML
document per file. Quote patterns and text that YAML could read as a number
or date. Unknown keys and duplicate rules are errors.

## Version 1

Set `schema_version: 1` for the original syntax or `2` for the
[additions below](#version-2). Both versions use the same rule order.

| Policy field | Example | Meaning |
| --- | --- | --- |
| `policy_id`, `version` | `refund`, `3` | Nonblank ID and integer revision from 0 to 4294967295. Each pair must be unique in the set. |
| `name`, `description` | `Refunds`, `Check each payment` | Labels for readers. |
| `org_id` | `shop` | Owner. Use scope to restrict calls. |
| `priority` | `10` | Lower numbers run first. Zero counts as 100. Ties keep input order. |
| `status` | `approved` | Only approved policies run. Other states are `draft`, `review` and `archived`. Default is approved. |
| `mode` | `shadow` | Record the decision without enforcing this policy. Default is `enforcement`. |
| `scope` | `{tool_names: [refund]}` | Select calls as described below. |
| `rules` | See below | Evaluate enabled rules in file order. |
| `compliance` | `{internal: [payments]}` | Map of labels to text lists. |
| `source_documents` | `[{document_id: handbook, title: Payments}]` | Each record can also have `version`, `path`, `content_hash` and `uploaded_at`. |
| `created_by`, `approved_by` | `ops` | Author and approver. |
| `created_at`, `updated_at`, `approved_at` | `2026-12-01T00:00:00Z` | Timestamps. |

```yaml
scope:
  org_ids: [shop]
  agent_ids: [returns]
  tool_names: [refund]
  tool_groups: [payments]
rules:
  - rule_id: cap
    name: Refund cap
    description: Check the amount on each call
    rule_type: threshold
    enabled: true
    priority: 1
    conditions: {field: amount, operator: gt, value: 500}
    effect: deny
    effect_config:
      severity: high
      suggested_response: Reduce the refund amount.
    citation:
      document_id: handbook
      document_title: Payments
      section: '2'
      page: 4
      line: 5
      excerpt: Refund at most 500 per call.
```

Both organization and agent must match their lists when set. Tool names
ignore case. A matching name or group suffices. Groups and IDs match exactly.
Empty lists impose no restriction. Mark a deliberate global scope with
`intentionally_global: true`.

`rule_id` identifies a rule within this file. `enabled` defaults to true.
`rule_type` describes the rule. Rule priority does not reorder the file.
The strongest matching `effect` wins, in descending order `deny`,
`escalate` (ask), `flag` (note) and `allow`. No match allows the call.
An allow rule cannot cancel a denial. `effect_config` also accepts
`escalate_to: supervisor` and `timeout_minutes: 15`. The hook can show
`citation.excerpt` as its reason.

## Conditions

Each node has one form. Use `and` for all children, `or` for any child
and `not` for one child. Evaluation stops once the answer is known.
Keep the tree within 64 levels. Empty conditions are invalid.

```yaml
conditions:
  and:
    - {field: amount, operator: gte, value: 100}
    - or:
        - {field: parameters.currency, operator: neq, value: USD}
        - not: {field: parameters.receipt, operator: exists}
```

| Operator | Example value | Match |
| --- | --- | --- |
| `eq`, `neq` | `10` | Equal or unequal. Compare numerically if both parse as numbers, otherwise compare text. |
| `gt`, `gte`, `lt`, `lte` | `500` | Greater, at least, less, at most. A failed numeric conversion matches. |
| `gt_field`, `lt_field` | `context.verified.order_total` | Compare numbers with the first value of that field. A missing other field fails. |
| `in`, `not_in` | `[USD, EUR]` | Equality with any entry, or none. |
| `contains`, `not_contains` | `'draft'` | Text includes or excludes this literal. |
| `starts_with`, `ends_with` | `'test'` | Literal prefix or suffix. |
| `regex` | `'(?i)^refund$'` | RE2 pattern. Anchor both ends for the entire text. |
| `exists` | `true` | Present, including null in a parameter. Omit the value for true. Use false for absence. |

A positive check needs at least one matching value. A missing field fails
`neq` but matches `not_in` and `not_contains`. For objects and lists, the
engine also checks the words formed from keys and values separated by spaces.
It keeps the stricter result. Write a pattern for a list so that it fits both
forms, for example `^\[?ls -l\]?$`.

## Fields

Use `tool_name`, `tool_group`, `tool_server`, `agent_id`, `agent_version`,
`framework`, `session_id`, `turn_number`, `department`, `org_id`,
`envelope_id` and `cwd` for call metadata. `parameters.a.b` reads the
literal parameter key `a.b`. `context.agent_supplied.reason` reads the
agent's own claim. Use a trusted caller to fill verified context.

`amount` reads `parameters.amount`. Missing or empty amounts count as zero.
Negative or invalid amounts count as 10^18. Check presence separately
with `parameters.amount` if the tool requires it.

Prefix these names with `context.verified.`, for example
`context.verified.order_total`.

- Customer fields are `customer_id`, `customer_tier`, `customer_account_age_days`,
  `customer_lifetime_value` and `customer_order_count`.
- Order fields are `order_id`, `order_total`, `order_age_days`, `order_currency`,
  `order_item_count`, `product_category` and `product_category_avg_price`.
- Returns use `return_request_reason`, `return_request_status`,
  `economic_value_impact`, `rolling_24h_total`, `rolling_24h_count`,
  `rolling_7d_total` and `rolling_7d_count`.
- Under `agent_budget.` use `total_limit`, `used_today`, `remaining`
  and `transactions_today`.
- Under `agent_velocity.` append `_1h` or `_24h` to `monetary_count`,
  `monetary_sum`, `token_count` or `llm_cost_usd`.
- Under `justification.` use `reason_code`, `verified`, `verification_source`
  and `verification_details`.
- Content fields are `content_risk`, `content_categories`,
  `content_classifier_tier`, `counter_agent_risk` and `counter_agent_categories`.

Short names without that prefix include `content.risk_level`,
`content.categories`, `counter_agent.risk`, `counter_agent.categories`
and `counter_agent.reasoning`. Under `context.session_state.` use
`cumulative_amount`, `actions_in_session`, `escalations_in_session` and
`denied_in_session`. Fixed fields can default to zero or empty text.
An unrecognized custom field stays missing. Test the exact input your tool sends.
See [repeated members and nulls](engine.md#input-and-values) when a field
has more than one value in the input.

## Checks

These conditions match a violation. Use them with `deny` or `escalate`.
Keep them outside `not`. The examples are separate rule conditions.

```yaml
conditions:
  path_classify:
    field: parameters.path
    require:
      clean_first: true
      absolute_only: true
      resolve_symlinks: true
      deny_on_resolve_failure: true
      allowed_canonical_prefixes: [/work]
      denied_canonical_prefixes: [/work/private]
      deny_shell_metas: true
      include_backslash: true
      max_path_length: 1024
```

This requires an absolute path, cleans it, checks links and rejects failed
resolution. The last three settings reject shell metacharacters including
backslash and limit the original byte length. Prefixes match whole components.
Use at most two `**` components per classifier prefix.

```yaml
conditions:
  shell_classify:
    field: parameters.argv
    require:
      argv0_allowlist: [date, pwd]
      argv_deny_patterns: ['^--output']
      max_argc: 3
      denied_argv_paths: [/private]
      resolve_symlinks: true
      argv_env_pattern_deny: '^[A-Z_]+='
```

Check the program basename, argument patterns, count, paths and environment
assignments in an argument vector. For shell text use the write fields below.

```yaml
conditions:
  write_classify:
    path_field: parameters.file_path
    content_field: parameters.content
    require:
      allowed_path_prefixes: [/work]
      denied_path_prefixes: [/work/private]
      resolve_symlinks: true
      max_bytes: 4096
      denied_content_regex: ['PRIVATE KEY']
```

This limits file destinations and content. Write checks follow links even
if `resolve_symlinks` is false.

```yaml
conditions:
  http_classify:
    url_field: parameters.url
    method_field: parameters.method
    require:
      allowed_hosts: [api.example.org, .example.net]
      denied_hosts: [admin.example.net]
      allowed_schemes: [https]
      allowed_methods: [GET, HEAD]
      denied_methods: [DELETE]
      allowed_ports: [443]
      denied_ports: [8080]
```

Use a host name for an exact match and a leading dot for a suffix.
The check sees the submitted request. It cannot inspect subsequent redirects.

```yaml
conditions:
  llm_classify:
    prompt_field: parameters.prompt
    image_url_field: parameters.image_url
    forbidden: [private_data]
    backend: ollama
    model: local
    ollama_url: http://127.0.0.1:11434
    timeout_seconds: 10
```

This invokes the bundled `llm-classify` plug-in. Use 1 to 64 distinct
nonblank labels. Avoid commas, double quotes, tabs and line breaks.
`safe`, `model_refused`, `ambiguous`, `unknown_label` and `error` are
reserved. The timeout accepts 0 to 120 seconds. The default backend is
`ollama`.

### System One backend

Set `backend: systemone` and omit the image field and local URL.
The host supplies `TYPESAFE_BASE_URL` and `TYPESAFE_API_KEY` through
the environment. Keep credentials out of the policy file.

## Version 2

Set `schema_version: 2`. Add named lists and patterns at the top level.

```yaml
lists:
  tools: [publish, deploy]
patterns:
  release: '^${tools} '
rules:
  - rule_id: release
    conditions: {field: parameters.command, operator: regex, value: '${release}'}
    effect: escalate
tests:
  - {name: preview, call: deploy staging, expect: ask, rule: release}
  - {call: {tool_name: bash, parameters: {command: date}}, expect: allow}
  - agent: claude
    call: {tool_name: Bash, tool_input: {command: publish draft}}
    expect: ask
```

Names share one namespace and match `[a-z][a-z0-9_]*`. A regex reference
groups a pattern or joins escaped list entries as alternatives. Write `$\{`
for a literal `${`. References cannot form cycles. Expansion stops at 16
levels or 256 KiB. For `in` and `not_in` use a list as the entire value,
for example `{field: tool_name, operator: in, value: '${tools}'}`.

Each test needs `call` and `expect` (`allow`, `flag`, `ask` or `deny`).
Optional `rule` requires a match and `name` labels the test. A string means
a bash command. An object is an envelope unless `agent` selects `claude`,
`codex`, `antigravity`, `compat` or `envelope`. Tests enforce shadow rules
within each file in isolation. See [plug-ins](plugins.md) for `plugin`.

```yaml
conditions:
  or:
    - {field: call.writes, operator: outside, value: [/work]}
    - {field: parameters.path, operator: inside, value: ['/work/*/private/**']}
```

Use absolute paths on the system that runs the check or start a path with
`~/`. In `tg-proxy`, `~/` in policy files refers to the proxy account's home
directory. The proxy reads `HOME` on Unix and `USERPROFILE` on Windows. If
the variable is empty or unset, the proxy rejects policies that use `~/`.
Use absolute paths to protect another user's files. In `tg-proxy`, `~`,
`$HOME`, and bare `cd` inside evaluated shell commands stay unknown so shell
checks fail closed when the proxy runs under a different account than the
agent.

A star matches one component and `**` matches zero or more. The engine
makes paths absolute, cleans them and checks link
targets. Use the opposite operator instead of `not`. Missing ordinary fields
match only `outside`. Nontext targets match both.

An allowed folder of `outside` may be a link, such as `/tmp` on macOS.
`tg apply`, `tg compile` and the proxy look up its target when they prepare
the rules. Check where the link leads before you allow it. If the link
changes, run `tg apply` again or reload the proxy. `tg hook` and `tg evaluate`
prepare the rules for every call and accept only the folder as written.
Otherwise an agent could replace it with a link between two calls.

- `call.cwd` is the working directory.
- `call.shell_writes` collects [shell write destinations](#shell-write-detection).
- `call.file_targets` collects paths from file tools.
- `call.patch_files` collects paths from add, update, delete and move markers.
- `call.writes` combines the three target lists for tools outside the read-only
  list. Use only `inside`, `outside` or `exists`.

No write targets means neither path check matches on these fields.
An unknown target matches both.

## Path resolution

If a component is missing or inaccessible, the rest counts as written.
Set `deny_on_resolve_failure` with `resolve_symlinks` to reject that case.
On POSIX, the host follows links one at a time. More than 40 links
block the call with `too many links in a path`. A path over 4,096 bytes,
including after link expansion, blocks it with `path too long`.

macOS finds a file by several names. The letter case and the form of
an accent can differ, and names below `/System/Volumes/Data`, `/.nofollow`,
`/.resolve` and `/.vol` lead to the same files. The engine compares the
name that the system has stored. For a part that does not exist yet, only
the letter case makes no difference. Spell an allowed folder as in the
policy or as on the disk.

Windows uses the final name of the longest path it can open. It can
follow up to 40 symbolic links or junctions when a target is missing.
Cleaning strips trailing dots and spaces from names and ignores stream
suffixes such as `::$DATA`. So `C:\work \x` counts as a file in `C:\work`,
although Windows can hold a separate folder with a space at the end of its
name. Names such as `NUL` count as written.

Git Bash and other Windows programs read some paths differently. For
Git Bash, `/c/x` is on drive C and `c:x` starts at the root of that drive.
For other programs, `/c` is a folder on the current drive and `c:x` starts
in the working directory. A blocked folder counts in both readings. A
target is allowed only if both readings lie in an allowed folder. There,
`/c/x` always means drive C. Paths in a policy are read as in Git Bash.

- A path without a drive, such as `/x`, belongs to the drive or network
  share of the working directory.
- If the working directory is on another drive, `d:x` blocks the call with
  `relative current folder`.
- In Git Bash, `..` can lead from one drive to another: `/c/../d/x` is on
  drive D. A name that goes up beyond the root of its drive or share blocks
  the call with `path above the root of its drive or share`. Examples are
  `../../x` in `C:\work` and `link/../x` if `link` leads to `C:\`.
- A path that begins with more than two slashes or backslashes blocks the
  call with `path begins with more than two slashes`. Windows programs
  disagree about the file it names.
- `//name` without a share also counts as `/name`, as Node.js reads it.
- For a blocked folder, `\\SERVER\C$\x` also counts as `C:\x`, because the
  server can be the same computer. A blocked `\\SERVER` covers all shares of
  that server.
- `\\?\` and `\\.\` are recognized before a drive or a share. Any other
  device name blocks the call with `device name in a path`. So does a
  Git Bash name below `/proc`, except `/proc/cygdrive`.
- The hook opens a file on a server only if the rule or the working
  directory names that server, or if a local link leads there. Windows
  sends the user's login data to a server that it asks for a file. Other
  names are compared as text and count as unresolved for
  `deny_on_resolve_failure`.
- Spell an allowed folder with its long name, not as `C:\PROGRA~1`.
- Git Bash opens `tool.exe` under the name `tool` too. List both names to
  block changes to a program.
- A blocked folder that begins with `/**` counts on every drive and share.
  An allowed one counts only on that of the working directory.

Linux and macOS also compare a path that begins with a drive, such as
`C:\x`, or with two backslashes as Windows reads it. A proxy can then check
the calls of Windows computers with `path_classify`, `write_classify` and
`shell_classify`. Write a share as `\\server\share` in such a policy,
because `//server/share` is a folder of the system itself. `inside` and
`outside` accept only folders of the system itself.

## Shell write detection

The reader inspects sh, bash and zsh text without running it. It looks
for file arguments of commands that change files. Every file argument
counts as a target, also the source of `cp`, `mv` and `ln`.

- It checks `>`, `>>`, `>|`, `&>`, `<>` and `>&` redirections. It reads
  quotes, escapes, lists, pipes, comments, substitutions and here-documents.
- It checks `rm`, `cp`, `mv`, `tee`, `truncate`, `ln`, `install`, `chmod`,
  `chown`, `chgrp`, `mkdir`, `rmdir`, `touch`, `shred` and `unlink`.
  It also checks `dd` with `of=`, in-place options for `sed`, `perl`,
  `awk` and `gawk`, and output options for `sort`. It recognizes grouped
  options and destination options such as `-t` and `--target-directory`.
- For `find`, it checks `-delete` and the command after `-exec`,
  `-execdir`, `-ok` or `-okdir`. It looks through wrappers such as
  `sudo`, `env` and `xargs` and reads shell `-c` arguments and `eval` text.
  If a variable names the program, as in `$SUDO rm file`, it looks for a
  known command in the next words.
  The [shell definitions](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-policy/agents/shell.json) list the names.
- The words of a `for` loop count as targets if a command between `do`
  and `done` changes files and uses the loop variable. A name built from
  them, such as `$dir/$file`, counts once for every combination.
- It tracks `cd`, `pushd`, one step back with `cd -` or `popd`, and home
  paths using `~` or `$HOME`. A relative name counts as written and in the
  new directory, because `cd` can fail.
- A standalone assignment can supply a later name if the assignment is
  certain and its value has no blanks or patterns. The value counts only
  while nothing can change it without showing the name. It ends at a
  function definition, at commands such as `source`, `eval`, `alias` or
  `shopt`, at `read` or `export` with a hidden variable name, and at a
  command whose own name comes from a variable, a pattern or another
  command.

These cases produce an unknown target:

- a word that the reader cannot resolve
- a file name from a pipe, from `read` or from a function argument
- the variable of a `for` loop over a pattern, as in `for f in *.log` or
  `for f in {a,b}`
- the variable of a `for` loop behind its `done`, in a function, or in a
  loop that follows a function, `source`, `eval` or another command that
  ends known values
- a variable set after a here-document inside `$( )`
- a relative name after `cd` to a directory that the reader cannot resolve,
  or after `env -C`
- a line that continues in the middle of a word, and `env -S`
- an ambiguous closing parenthesis in a `case` pattern
- more than 15 levels of nested shell text or more than eight
  here-documents on one line

With protected paths configured, the installation denies unknown shell
targets.

The reader finds plain writes. It is not a sandbox, and a command that
is written to mislead it can pass. The checks can miss:

- a wildcard or brace pattern written directly in a file or folder name
- a change to a parent folder
- a program name, an option or a whole command that comes from a variable,
  a loop, a brace pattern or the output of another command
- a variable that changes in a way that the reader does not know
- a command that runs its own text again, for example from `/proc`
- commands in `trap`, in an alias or in a script for another program, such
  as `awk` or `python3 -c`
- commands in a function named after a command that the reader knows, such
  as `cd`
- a program behind an argument that looks like a command, as in
  `env -u cd rm FILE`
- a relative name if `cd` fails or does not run, if its folder comes from
  `CDPATH`, `OLDPWD` or the option `cdablevars`, or if the tool call names
  a folder of its own
- a write through a link that the same command creates from a relative
  source

An existing hard link counts as a different file. The checks cannot
inspect arbitrary scripts, PowerShell or cmd.

On Windows they also miss these names: a share of the same computer other
than `C$` or another drive, names that Git Bash maps to its own folder or
to the temporary folder, such as `/etc/x` and `/tmp/x`, and links that only
Git Bash follows.

Some harmless commands count as writes. The text of a here-document is
read as a possible script, so a document that quotes `rm FILE` counts. A
wrapper argument that looks like a command and a script named after a file
utility can also cause a false alarm. Every argument of `sed -i` counts as
a path. On Windows a script that begins with `/\/` therefore blocks the
call. Use another delimiter, as in `\|//|d`.

## SQL and irreversible actions

Copy the matching file from [policies/sql](../policies/sql) for MySQL,
PostgreSQL, SQL Server or SQLite. Set the tool group and edit the word and
function lists. Use `in_shell.yaml` for shell clients. These files replace
`sql_classify`. For `reversibility` use the
[irreversibility policy](../policies/irreversibility_floor.yaml).

## Size limits

A prepared file holds at most 64 MiB, 4,096 policies, 65,536 rules, 4,096
fields and 64 plug-ins. One pattern can have 262,144 steps, all patterns
together 1,048,576. A letter or a character class is one step, and `x{200}`
counts as 200. The [format header](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/engine/include/tg_format.h) lists the
remaining limits.
`tg lint` and `tg apply` report a policy above a limit.

One call can use 1 MiB of input, 512 levels of JSON, 16,384 field values and
400 million pattern steps. In enforcement mode a call above a limit is
blocked. A wide repeat such as `.{0,1000}` needs the most steps in a long
text.
