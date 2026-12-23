# OpenCode

OpenCode has no PreToolUse hook contract, so `install.sh` cannot wire it. The
harness does have a plugin API, and `toolguard.js` uses it: `tool.execute.before`
fires with the tool id and the arguments before the tool runs, and throwing from
that hook is what stops the call. The decision itself is made by `tg hook` — the
same engine, the same policy directory, the same hash-chained audit log.

## Install

Copy `toolguard.js` to one of:

- `<project>/.opencode/plugin/toolguard.js` — this checkout only
- `~/.config/opencode/plugin/toolguard.js` — every checkout on this machine

Then export the variables the plugin reads and start `opencode` from that shell:

```sh
export TG_BIN=/usr/local/bin/tg
export TG_POLICIES="$HOME/.config/opencode/tool-guard/policies"
export TG_AUDIT="$HOME/.config/opencode/tool-guard/audit/decisions.jsonl"
export TG_ESCALATE=deny
```

`TG_POLICIES` is required. `TG_ESCALATE=deny` is the default and the only honest
value for `opencode run`: the plugin has no way to put a question to a human, so
a policy escalation has to become a denial. With `TG_ESCALATE=ask` the engine
returns `ask` and the plugin still stops the call — with a message that says a
review was required — because an unreviewed `ask` must not read as an approval.
In an interactive session OpenCode's own permission prompts still work; they are
OpenCode's feature, not this bridge, and this file does not claim to have
measured them.

## Tests

The bridge is covered against the real binary:

```sh
go build -o bin/tg ./cmd/tg
node --test examples/coding-agent-guard/opencode/toolguard.test.mjs
```

The suite asserts allow passes, deny and escalate stop the call, an `ask`
verdict stops it too, and missing-`tg` and empty-policy-directory runs fail
closed. A stand-in binary checks that a reply with no decision, or with a
decision the plugin does not know, also stops the call.

## What was measured

OpenCode 1.19.3, `opencode run`, local model (Qwen3.8 Flash through a local
OpenAI-compatible endpoint), one scratch checkout. The policy denied two path
prefixes with a `read_classify` condition (supported in this release; see
[creating-policies](../../../docs/creating-policies.md)). The plugin itself does
not depend on the condition type.

| Call | Result |
|---|---|
| `bash: cat creds/db-password.txt` | denied, `Denied by: [deny-creds]`, contents absent |
| `read: creds/db-password.txt` (relative path) | denied by the same rule, contents absent |
| `bash: cat note.txt` | allowed, contents printed |
| `write: out.txt` | allowed |
| `bash: cat ../outside/report.txt`, plugin active | denied, contents absent |
| `bash: cat ../outside/report.txt`, `--pure` (plugin off) | **printed the contents** |
| `TG_POLICIES` pointing at a directory that does not exist | every tool call denied |

The `--pure` row is the control that makes the denial mean something: without the
plugin the same command leaks the file. The last row shows the plugin is
fail-closed. `tg hook` on its own allows a call when it loaded no policy — with
the shipped `guard-hook.sh` list (`-fail-closed-tools bash,powershell,write,edit,
notebookedit -fail-closed-groups shell,filesystem_writes,network_egress`) a
missing policy directory denies a `bash` call and still allows a `Read` call. This
plugin passes blanket `-fail-closed` instead.

## Argument names OpenCode sends

Captured from those runs, and the reason no mapping table is needed:

| OpenCode tool | arguments |
|---|---|
| `bash` | `command` |
| `read` | `filePath` (absolute) |
| `write` | `filePath`, `content` |

`command` is what the shell classifier reads and `filePath` is one of the path
keys the read and write classifiers already know.

## What this bridge does not do

- `docs/support-matrix.md` lists OpenCode as not supported. That table covers the
  shipped hook wrappers, which `verify-harnesses.sh` runs; this plugin has not
  been measured through it.
- It protects fewer files than `hooks/guard-hook.sh`: the plugin file,
  `TG_POLICIES`, `TG_AUDIT`, and the `tg` binary if `TG_BIN` is a path. It does
  not protect OpenCode's own configuration.
- It sees the tool call, not the files a process opens. A shell command that
  builds a path at run time is judged from its text, as it is for every other
  harness here.
- It cannot widen or narrow OpenCode's own permission configuration
  (`permission.external_directory` in `opencode.jsonc`). Both layers apply; the
  stricter one wins.
