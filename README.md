# Tool Guard Core

Tool Guard checks a proposed action before an AI agent runs it. Your team writes
the rules in YAML. A rule can allow a call, flag it for the log, ask a person
or deny it. For example, if your rule asks before a Git push, the answer to
`git push origin main` includes this line.

```text
Escalated by: [push] Ask before pushing (effect: escalate)
```

## Guard a coding agent

Put `tg` and `tg-hook` from the same [release](https://github.com/dimaggi-ai/tool-guard-core/releases)
together on your PATH. For Claude Code 2.1.139 or later, preview the change first.

```sh
tg protect claude
```

The default installation enforces a starter policy. To watch first, follow
[Watch first](docs/protect.md#watch-first) with the policy below before installing.

```sh
tg protect claude -apply
tg status claude
```

With `-apply`, `tg` prints the paths it uses. On Linux the installation folder is
`~/.config/tool-guard`. Restart Claude Code and ask it to run `git status`.
In that folder, check the last record for the tool name, decision and action taken.

```sh
tail -1 audit/calls.jsonl
```

In watch mode the hook lets calls through once it can read the prepared rules.
Switch `mode` to `enforce` in `install.yaml` and apply the change when ready.
See [hook setup](docs/protect.md) for Codex, Antigravity and upgrades.

## Write a rule

Save this as `policies/team.yaml` in the installation folder. Include that path
under `policies` in `install.yaml`. The example checks a literal prefix.
It only covers commands that start with those characters.

```yaml
schema_version: 2
policy_id: team-push
name: Review pushes
version: 1
status: approved
mode: enforcement
scope: {tool_names: [bash]}
rules:
  - rule_id: push
    name: Ask before pushing
    rule_type: pattern
    conditions:
      field: parameters.command
      operator: starts_with
      value: 'git push'
    effect: escalate
tests:
  - {call: git status, expect: allow}
  - {call: git push origin main, expect: ask, rule: push}
```

Run these commands in the installation folder after each edit.

```sh
tg test policies/team.yaml
tg apply
```

```text
policies/team.yaml: ok test 1: allow
policies/team.yaml: ok test 2: ask
```

The [policy catalog](policies/README.md) lists ready-made files and the
limits of each. Copy the ones you need and edit them for your tools.

## Check calls in your program

Put a copy of `team.yaml` alone in a folder named `team`. Save this as `call.json`.

```json
{"tool_name":"bash","parameters":{"command":"git push origin main"}}
```

For repeated calls, start the proxy and send the request from another terminal.

```sh
tg-proxy -listen 127.0.0.1:19091 -policy-dir team
```

```sh
curl -sS --max-time 2 -H 'Content-Type: application/json' --data-binary @call.json http://127.0.0.1:19091/evaluate
```

For one call, run the CLI directly.

```sh
tg evaluate -policy team/team.yaml -call call.json
```

Both return `"action_taken":"escalated"`. Hold the call for approval.
Your program must enforce the answer and stop on errors.

With the [Python client](sdk/python/README.md) and the proxy above, try a read.

```python
from toolguard import ToolGuard
guard = ToolGuard(mode="proxy", proxy_url="http://127.0.0.1:19091", agent_id="demo", org_id="team")
print(guard.evaluate_raw("bash", {"command": "git status"}).decision)
```

```text
allowed
```

## How it works

```text
policy files -> tg apply -> prepared rules file -> tg-hook  -> log
policy files -> tg-proxy -> prepared rules in memory        -> log
```

The C engine has no rules of its own. Rust code checks and prepares the files.
The hook answers one call. The proxy keeps the prepared rules in memory.

## Limits

Only calls sent to Tool Guard get checked. A hook depends on the
[agent's response](docs/support-matrix.md). Use operating system permissions
to restrict what a process can do.

File checks look for common shell writes. Review the
[supported commands and limits](docs/creating-policies.md#shell-write-detection)
before relying on them to protect a folder.

A web rule sees requests sent through the named tools. It cannot monitor
network traffic. A per-call refund cap cannot limit total spend.

New in 0.9.0: the engine does not recognize SQL on its own. Install the
[SQL policy file](policies/README.md) for your database if agents run queries.

## Build from source

Use stable Rust with Cargo, a C11 compiler and Make. From the repository root run

```sh
make -s build
```

The four programs are in `bin/`. See the [guides](docs/README.md),
[release notes](Release-Notes.md) and [license](LICENSE).

## Core and Enterprise

Core provides the decision engine under the Apache 2.0 license.
[Tool Guard Enterprise](https://dimaggi.ai/products) adds an MCP gateway and
[management tools](docs/oss-vs-enterprise.md).
