# Operate an installation

Use [hook setup](protect.md) to create `install.yaml`. Paths in it are
relative to that file. `install_version` is 1. List files or directories
in `policies` and assign each agent an `agent_id` under `agents`.
Both lists of sources and agents must be nonempty. Unknown keys and
incorrect types are errors. A policy directory contributes its top-level
`.yaml` and `.yml` files in filename order.

| Setting | Default | Effect |
| --- | --- | --- |
| `mode` | `enforce` | Use `watch` to observe calls. |
| `protect_self` | true | Guard the installation, policy folders, programs and agent settings. Ask before commands that change the installation. |
| `protect_paths` | `[]` | Add protected paths. |
| `unknown_tools` | `allow` | Set `deny` to require explicit tool names in approved enforcement policies. |
| `log` | `audit/calls.jsonl` | Existing installations keep their log path. Empty text disables logging. |
| `log_required` | true | Block if the log cannot be written. |
| `on_unreadable` | `deny` | Other choices are `ask` and `allow` for unreadable input. |
| `on_allow` | `pass` | Keep Claude's permission checks. `approve` explicitly approves. |
| `on_ask` | `deny` | Set `ask` only for interactive Antigravity use. |
| `time_ms` | 10000 | Hook deadline, 100 to 20000 ms. |
| `plugins` | no entries | [Register trusted programs](plugins.md). |

Self-protection covers the installation, each policy folder, `tg`,
`tg-hook`, `llm-classify`, configured plug-ins, the log and its lock.
It also protects the Claude configuration directory and registered agents'
settings, hooks, state files and backups, including a custom Codex home.
Claude can still write its plans in `~/.claude/plans` and its notes in
`~/.claude/projects/*/memory`. If one of these folders is a symbolic link,
its target stays protected.

A protected path that leads through a symbolic link is protected under both
names. After you redirect such a link, run `tg apply` again.

Tool Guard asks before running `tg apply`, `tg rollback`, `tg upgrade`,
`tg protect` or `tg unprotect`. Mentioning a command in a commit message
does not require approval. Tool Guard also asks before writes to `.claude/settings.json`,
`.claude/settings.local.json`, `.codex/config.toml`, `.codex/hooks.json`
or `.agents/hooks.json` in any folder. Copying, moving, installing or linking
a file into one of those folders also requires approval. So does copying one
of those files to another place. Protected paths still take precedence.

If the log is a symbolic link, `tg apply` records the target path in the
rules. Self-protection covers both paths and their `.lock` files. The hook
keeps writing to that target if you redirect the link. Check `audit_path`
in `tg status` and run `tg apply` to switch to the new target.
`tg hook` and `tg-proxy` resolve `-audit-log` when they start and use the
lock next to the target.

Review the diff before activation. A failed policy test leaves the previous
rules active. To recover from an unwanted change run `tg rollback`.
This exchanges `active.tgp` and `active.json` with `previous.tgp` and
`previous.json`. If `active.tgp` is missing or damaged, rollback restores
the previous pair and keeps the backup. The manifest records source hashes
and metadata for each policy and rule. Correct the sources before applying again.

## When the log cannot be written

The hook waits up to five seconds for exclusive access to `<log>.lock`.
Its own timer can expire sooner. On Unix it creates the log and lock
with mode `0600`. A failed append rolls back to the previous file size.

In enforcement mode a required log failure blocks the call. In watch
mode the hook allows it. With `log_required: false` the hook reports
the error on standard error and keeps the policy decision.

| Message | What to do |
| --- | --- |
| `cannot write the audit log` | Check free space and the file size limit. |
| `cannot open or lock the audit log` | Check ownership and permissions on the folder, log and lock file. Check for another writer. |
| `the last record of the audit log is damaged` | Preserve the file and [verify the chain](audit-export.md) before starting a new log. |
| `missing audit log` | Set a nonempty log path for required logging. |
| `no memory for the audit log` | Check available memory and the process memory limit. |
| `no valid time for the audit log` | Check the system clock. |
| `too large for the audit log` | Reduce the size of the [record](engine.md#hook-audit-record), including plug-in details. |

If 0.7 or earlier wrote the last record, the hook checks only its form.
Run `tg verify` to recalculate its hash.
If the last record is complete but lacks a newline, the hook adds one.
After a crash it can remove a single unfinished hook record without a
newline if the preceding record is valid or the file has no other record.
It leaves any other damaged last line in place and refuses to append.

## Proxy

Bind to loopback or place access controls in front of the service.
Limit access to audit data and the approval routes. Check `/healthz` for
liveness, `/readyz` before sending calls, `/policies` for loaded rules and
`/metrics` for counts. Reload policy files with SIGHUP on Unix.
Inspect readiness and the loaded policies after a reload.

The proxy verifies the chain at startup, removing a single unfinished
trailing record without a newline (printing one line) when it sits alone
or behind a valid record, and refuses to start if any other record is
damaged. It waits up to 200 ms for the lock and holds it until shutdown.
Give the proxy and hook separate log files.

The proxy serves up to 2,048 connections at the same time and closes any
connection above that number without an answer. A client has 5 seconds from
accept to send the headers of the first request. Treat a closed connection
like a denied call.

With `-velocity-track`, the proxy evaluates one call at a time per key.
It uses the updated totals unless the caller supplies
`context.verified.agent_velocity`. The default key is `agent_id`.
Calls without an agent ID share one key by default. Calls without an
amount also wait their turn.

Up to 16 calls can wait per key and 128 across the proxy. If the queue
is full or a call waits 250 ms, the proxy denies the call, logs the
decision and returns HTTP 429. Calls for idle keys can still start.
The 250 ms limit applies only to the wait for a turn. It does not
interrupt a plug-in that is already running.

Send exactly one `Host` header for HTTP/1.1 and no leading blank line. Up
to 256 header lines (64 KiB total) are accepted; more return HTTP 431. If
you repeat `Content-Length`, each value must contain only decimal digits
and give the same length. The only accepted transfer encoding is a single
`chunked` header on HTTP/1.1. The proxy ignores the content of trailer lines.
It refuses a request if one does not end in CRLF or if there are more than
256. Combining `chunked` with `Content-Length` or breaking these framing
rules returns HTTP 400. Unsupported `Expect` values
return HTTP 417. Bodies are limited to 1 MiB (including the injected block
under `-velocity-track`, which returns HTTP 413 when exceeded). For absolute
HTTP and HTTPS URLs with a path, the proxy routes by that literal path
without decoding percent escapes.

Keep approval state and velocity windows in mind before restarting.
They live in memory.
