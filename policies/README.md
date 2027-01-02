# Policies

Ready-made policy files for Tool Guard. Copy a file and edit its lists or limits to fit your tools.

| File | What it does | What it does not see |
|------|---------------|----------------------|
| [`coding_agent_context_files.yaml`](coding_agent_context_files.yaml) | Asks before file tools or shell commands write agent instruction or hook config files (`AGENTS.md`, `CLAUDE.md`, `.mcp.json`, `.claude/settings.json`, `.codex/hooks.json`, `.gemini/config/hooks.json`, and related files). | Writes performed inside a script run by a shell command, or paths built at runtime when the command text does not name the file. |
| [`coding_agent_egress.yaml`](coding_agent_egress.yaml) | Denies outbound HTTP calls to cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`, `metadata.goog`) and any scheme other than `https`. | Outbound requests made through shell tools (`curl`, `wget`) or DNS lookups; does not restrict other HTTPS hosts unless you add `allowed_hosts`. |
| [`coding_agent_reads.yaml`](coding_agent_reads.yaml) | Denies reading common credential stores (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube/config`, package and cloud tokens, browser profiles) by file tools or shell commands; asks before reading agent config files or `.env` files. | Searches rooted above a credential folder that do not name it, or paths assembled at runtime inside a script. |
| [`coding_agent_secrets.yaml`](coding_agent_secrets.yaml) | Denies 14 vendor-documented key formats leaving the machine through web requests, `curl`, `wget`, `git push`, `gh`, `scp`, or `nc` to unlisted hosts (allows presigned S3 URLs); denies uploading `.env` or staging key files for GitHub. Flags the same key formats in local commands or file writes (change `flag` to `escalate` after checking logs). | Passwords, JWTs, generic high-entropy strings, secrets read from environment variables or files at runtime, nested command substitutions, and encoded or split keys. |
| [`coding_agent_shell.yaml`](coding_agent_shell.yaml) | Denies recursive `rm` on `/`, system folders, or `$HOME`/`~`; asks on any other recursive or forced `rm`, and on outbound or history-rewriting `git` commands (`push`, `reset --hard`, `clean -f`, `rebase`, `filter-repo`, `filter-branch`, `update-ref -d`, `branch -D`). | Destructive commands run inside a script file, aliases, or non-shell tools; other destructive shell commands such as `dd` or `mkfs`. |
| [`coding_agent_writes.yaml`](coding_agent_writes.yaml) | Denies file-tool writes to system folders (`/etc/`, `/root/`, `/usr/`, `/bin/`, `/sbin/`, `/boot/`, `/var/`), `coding_agent_writes.yaml`, `decisions.jsonl`, Tool Guard state paths, files over 5 MiB, and PEM private keys. | Shell redirects or programs writing files from a shell tool; does not restrict workspace folders unless you add `allowed_path_prefixes`. |
| [`irreversibility_floor.yaml`](irreversibility_floor.yaml) | Asks before writes to Tool Guard policy locations and before destructive or irreversible calls (money movement, deploys, destructive shell commands, non-read SQL, unknown tool names). Allows named read-only tools and plain reads. | Side effects hidden inside a tool whose name starts with a read-only word, commands executed indirectly from a script file, or dialect-specific SQL functions not in its word list (pair with `policies/sql/<dialect>.yaml` for strict SQL allowlisting). |
| [`llm_token_spend_guard.yaml`](llm_token_spend_guard.yaml) | Uses strict `>` comparisons on `context.verified.agent_velocity.*` for `llm_usage` tools: escalates above `$50`/h, denies above `$300`/day, and flags above `10,000,000` tokens/day (exact limit values are allowed). | Calls where the caller or upstream gateway does not supply `llm_cost_usd_1h`, `llm_cost_usd_24h`, and `token_count_24h` in verified context. |
| [`refund_cap.yaml`](refund_cap.yaml) | Denies `issue_refund` calls with `amount > 500`. Narrow scope on purpose so `tg lint` reports the missing `tool_groups` and free-text checks. | Sibling refund tools under other names, split refunds across multiple calls, or dollar amounts mentioned only in free-text fields. |
| [`refund_cap_strict.yaml`](refund_cap_strict.yaml) | Denies `issue_refund`, `process_return`, and `monetary_outflow` calls with `amount > 500`. Asks when a dollar sign in `parameters.reason` is immediately followed by at least three digits or commas in any combination. Both `fee=$100` and `$10,` match. | The text check misses `$ 100` and `100`. For totals across calls, add `refund_velocity_cap.yaml`. |
| [`refund_velocity_cap.yaml`](refund_velocity_cap.yaml) | Denies when `monetary_sum_1h > 5000` and asks when `monetary_count_24h > 100` on `issue_refund` / `monetary_outflow`. | Calls where neither `tg-proxy -velocity-track` nor the caller supplies `context.verified.agent_velocity.*`. |
| [`sql/in_shell.yaml`](sql/in_shell.yaml) | Asks on any shell command that starts `mysql`, `mariadb`, `psql`, `sqlcmd`, or `sqlite3`, unless the whole command is one plain read query with no inner quotes, backslashes, redirects, `;`, comments, or write keywords. | Database clients invoked from a script, alias, or non-shell tool, or queries run through language drivers (`python`, `node`). |
| [`sql/mysql.yaml`](sql/mysql.yaml) | For `mysql` tools: denies `DROP` and `TRUNCATE`; asks on writes, comments, multiple statements (`;` followed by another token), unknown functions, or malformed text; allows plain reads (including a single trailing `;`) using the listed words and functions. | Queries sent to tools outside `tool_groups: [mysql]`, stored procedure side effects, or dialect extensions not in the word lists. |
| [`sql/postgres.yaml`](sql/postgres.yaml) | For `postgres` tools: denies `DROP` and `TRUNCATE`; asks on writes, CTE mutations, `COPY`, `DO`, comments, multiple statements (`;` followed by another token), or unlisted functions; allows plain reads (including a single trailing `;`). | Queries sent to tools outside `tool_groups: [postgres]`, view or trigger side effects, or custom read-only functions until added to `functions`. |
| [`sql/sqlite.yaml`](sql/sqlite.yaml) | For `sqlite` tools: denies `DROP` and `TRUNCATE`; asks on writes, `ATTACH`, `DETACH`, unlisted `PRAGMA`, `VACUUM`, comments, multiple statements (`;` followed by another token), or unlisted functions; allows plain reads (including a single trailing `;`) and listed read-only `PRAGMA`s. | Queries sent to tools outside `tool_groups: [sqlite]` or calls run through `sqlite3` in a shell (pair with `sql/in_shell.yaml`). |
| [`sql/sqlserver.yaml`](sql/sqlserver.yaml) | For `sqlserver` tools: denies `DROP` and `TRUNCATE`; asks on writes, `EXEC`, `BULK`, `OPENROWSET`, `GO`, comments, multiple statements (`;` followed by another token), or unlisted functions; allows plain reads (including a single trailing `;`). | Queries sent to tools outside `tool_groups: [sqlserver]` or calls run through `sqlcmd` in a shell (pair with `sql/in_shell.yaml`). |

## How to use a policy file

1. Set up protection for an agent (creates the installation folder, `install.yaml`, and starter policy):

```bash
tg protect claude -apply
```

2. Copy the policy files you want into the `policies/` folder inside your installation folder, list them under `policies:` in `install.yaml`, and edit their word lists or limits for your environment.

3. Check syntax, warnings, and embedded `tests:` (for `schema_version: 2` files):

```bash
tg lint -policy policies/coding_agent_reads.yaml
tg test policies/coding_agent_reads.yaml
```

4. Compile and activate the updated policy set:

```bash
tg apply
```

If an error occurs or a test inside a policy file fails, `tg apply` leaves the active rules unchanged. Use `tg rollback` to switch back to the previous compiled ruleset.

## Replacements for removed 0.8.1 rule types

Tool Guard 0.9.0 removes the built-in `sql_classify` condition and the `reversibility` field. Both are replaced by `schema_version: 2` policy files whose word lists you can inspect and edit:

- `sql_classify` is replaced by [`sql/mysql.yaml`](sql/mysql.yaml), [`sql/postgres.yaml`](sql/postgres.yaml), [`sql/sqlite.yaml`](sql/sqlite.yaml), and [`sql/sqlserver.yaml`](sql/sqlserver.yaml) for direct SQL tools, and [`sql/in_shell.yaml`](sql/in_shell.yaml) for database clients started from a shell. See [`../examples/postgres-attack/policies/db-protect.yaml`](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/examples/postgres-attack/policies/db-protect.yaml) for an example migration.
- `reversibility` is replaced by [`irreversibility_floor.yaml`](irreversibility_floor.yaml), which carries the tool-name, group, shell, and SQL word lists directly under `lists:` and `patterns:`.

Additional scenario policies live under [`../examples/`](../examples).
