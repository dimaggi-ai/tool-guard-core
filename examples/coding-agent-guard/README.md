# Guard coding-agent calls

Put `tg` and `tg-hook` from one release on your PATH in the same folder.
Run the first command to review the settings. The second installs the hook.

```sh
tg protect claude
tg protect claude -apply
tg status claude
```

Replace `claude` with `codex` or `antigravity` for the other agents.
Restart the agent. For Codex, enable `features.hooks` in `config.toml`,
then review and trust the command in `/hooks` after each hook change.

If you used the `install.sh` of 0.8.1, follow
[the steps below](#replace-the-081-example-hook) before you update the checkout.

| Agent | What stops the call in enforcement mode | What can still run |
|---|---|---|
| Claude Code | Deny or exit 2 blocks. Ask requires approval. | An allowed call goes through normal permissions. Before 2.1.295 a missing hook or crash can let a call run. |
| Codex | A trusted hook exits 2 for both deny and ask. | Calls can run if hooks are disabled or the new command is untrusted. |
| Antigravity | A JSON denial with exit 0 blocks. Tool Guard sends this for ask by default. | A missing hook, an external timeout, exit 2 or an unanswered ask can let a call run. |
| [OpenCode](opencode/README.md) | The plug-in stops deny, ask and hook failures. | Without the plug-in the hook never runs. |

## Check the log and change a rule

Ask the agent to run `git status`. In the installation folder shown by
`tg protect`, inspect the last record and verify the chain.

```sh
tail -n 1 audit/calls.jsonl
tg verify -file audit/calls.jsonl
```

In `policies/coding_agent_shell.yaml`, change the effect of
`review-dangerous-git-mutation` from `escalate` to `deny`. Set its citation
excerpt to `This Git operation is blocked.` so the hook explains the denial.
Change `expect: ask` to `expect: deny` for that rule's examples. Then run

```sh
tg test policies/coding_agent_shell.yaml
tg apply -dry-run
tg apply
```

## Remove the hook

```sh
tg unprotect claude
tg unprotect claude -apply
```

Restart the agent. The policies and log stay in the
[installation folder](../../docs/protect.md).

## Replace the 0.8.1 example hook

The `install.sh` of 0.8.1 registered a script from this folder:
`hooks/anthropic-hook.sh` for Claude Code and Codex, and
`hooks/antigravity-hook.sh` for Antigravity. Version 0.9.0 does not contain
these scripts, and `tg upgrade` does not change such an entry.
Do these steps for each agent before you update the checkout:

1. Install the new hook beside the old one with `tg protect claude -apply`.
2. If you changed `policy.yaml`, copy your rules into the installed policy.
   Then run `tg apply`.
3. Restart the agent, run a harmless command and check the new audit log.
4. Delete only the old entry from the settings by hand. The old
   `install.sh --uninstall` would replace the whole settings file.

| Agent | Settings file | Old entry |
|---|---|---|
| Claude Code | `~/.claude/settings.json` | `hooks.PreToolUse`, the command that ends in `anthropic-hook.sh` |
| Codex | `~/.codex/hooks.json` | `PreToolUse` at the top level, the command that ends in `anthropic-hook.sh` |
| Antigravity | `~/.gemini/config/hooks.json` | `toolguard-coding-agent-guard` |

If you have already updated the checkout, the old entry names a missing file
and may no longer check calls. Do the steps now.

Treat an entry that runs `guard-hook.sh` or its wrapper in the same way.
