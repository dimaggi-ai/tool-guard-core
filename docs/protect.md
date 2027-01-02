# Install the Tool Guard hook

Put `tg` and `tg-hook` from the same release in one folder on your PATH.
On Windows the files end in `.exe`. Keep both programs there while the hook is installed.

Run these commands from your own terminal. The first shows the proposed settings.
The second prepares the rules and then registers a hook for all tools
with a 30-second timeout. Keep the files that end in
`.tool-guard-state.json` and `.tool-guard.bak` beside the agent settings
when present.

```sh
tg protect claude
tg protect claude -apply
tg status claude
```

Claude Code needs version 2.1.139 or later for this hook.
From 2.1.295, Tool Guard also sets `onFailure` to `block`.
New installations enforce the starter policy. It asks before a Git push and
denies recursive deletion of a system directory. An allowed call still goes
through the agent's usual permission checks.

The default installation folder is `tool-guard` under the platform configuration folder.
On Linux this is `$XDG_CONFIG_HOME` or `~/.config`. On macOS it is
`~/Library/Application Support`. On Windows it is `%APPDATA%`.
An existing installation under `~/.config/tool-guard` can take precedence
when the native folder does not exist. Use `-dir` to select a different folder.

## Watch first

To start in watch mode, create `install.yaml` in the installation folder
before running `tg protect`. Put your policy in `policies/team.yaml` there.

```yaml
install_version: 1
policies: [policies/team.yaml]
agents:
  claude: {agent_id: tool-guard-claude}
mode: watch
```

Run the installation commands above. In watch mode, `tg status` returns 3.
The hook logs decisions without stopping calls. A missing or damaged
rules file can still block a call.
Check `audit/calls.jsonl` in the installation folder. Before switching to
`enforce`, review [shell write detection](creating-policies.md#shell-write-detection),
[hook failures](engine.md#hook-replies) and
[log errors](operating.md#when-the-log-cannot-be-written).

## Test and apply a change

In the installation folder, edit the file shown as `policy_path` by
`tg status`. A new installation starts with `policies/coding_agent_shell.yaml`.
Add an example under `tests` for each change. Set `expect` to `allow`,
`flag`, `ask` or `deny`. Run these commands from the installation folder.

```sh
tg test policies/coding_agent_shell.yaml
tg apply -dry-run
tg apply
tg status
```

If you installed with `-dir`, add the same `-dir FOLDER` to `tg apply` and
`tg rollback`. Do the same if the default folder has changed since. Without
the option they work on the default folder. The messages of
`tg` repeat the option for you. If you installed with `-config`, add the same
`-config FILE` to `tg status`.

The test command checks one file at a time. It treats a rule that uses a
plug-in as a match in scope and does not start the program.
The preview checks the policies and their tests and shows the changes.
Apply replaces `active.tgp` after the engine opens the new file.
To put the previous rules back, run

```sh
tg rollback
```

Rollback exchanges the active rules and their manifest with the previous pair.
Run it again to switch back. If the active rules or `active.json` are missing or damaged,
rollback restores the previous pair and keeps that backup.
Source files stay unchanged.

Status prints one JSON line. For a 0.9.0 installation it runs `tg-hook`
with temporary rules that deny one test call without logging it. The hook
must respond within two seconds with a denial the agent understands.
The hook must be enabled, its matcher must cover all tools and the active
rules must match `active.json`. Protection also requires `enforce` mode and
at least one enabled rule in an approved enforcement policy.
Changes to the sources or a plug-in set `needs_apply`. The previous rules
remain active until you run `tg apply`.

Run status from the folder where you use the agent. It checks user settings
and each folder up to the repository root. For Claude Code it checks
`disableAllHooks` in `.claude/settings.json` and `.claude/settings.local.json`.
For Codex it checks whether `features.hooks` is false in `.codex/config.toml`.
These checks cannot confirm that the agent trusts or runs the hook.

## Codex and Antigravity

```sh
tg protect codex -apply
tg status codex
tg protect antigravity -apply
tg status antigravity
```

Codex uses `$CODEX_HOME/hooks.json`, normally `~/.codex/hooks.json`.
Check that [features.hooks](https://developers.openai.com/codex/config-reference/) is enabled.
Restart Codex and open `/hooks`. Review the Tool Guard PreToolUse command
and trust it. [Codex skips new or changed hooks until you trust them](https://developers.openai.com/codex/hooks/).
Tool Guard leaves your trust settings alone.

Antigravity uses [the global hooks file](https://antigravity.google/docs/hooks/?tab=cli)
at `~/.gemini/config/hooks.json`. A request for approval becomes a denial
by default. Set `on_ask: ask` for interactive use and run `tg apply`.
A missing hook or an external timeout can let a call run.
Check the audit log after a harmless call in each agent.

Adding an agent preserves comments in `install.yaml`. If Tool Guard cannot
make a safe edit, it leaves the file unchanged. Merge the printed entries
into the existing settings, including any `protect_paths`, then retry.
Agents in the same installation share policies, mode and log.
Use separate installation folders if they need different settings.

## Upgrade from 0.8.1

Keep the old executable at its original path. Run the new `tg` from a
separate folder with its matching `tg-hook`.

```sh
tg upgrade
tg upgrade -apply
tg status claude
```

Upgrade requires one policy source and absolute paths for the source,
protected paths and any log. It preserves the matcher, log and explicit
approval of allowed calls. If the matcher limits coverage, upgrade lists
the tool pattern in a warning. Status returns 3 until the hook covers all tools.
Either fail-closed flag selects `on_unreadable: deny`. Without either flag,
upgrade selects `allow`.
Upgrade drops the caller's `-mode shadow`. Check the policy modes before
restarting. The state file keeps the original hook entry for undo.
It compares the policies with the latest nonempty policy set in the verified
log, including rotated files. It skips calls denied before policy loading.
If there is no such record, the upgrade reports that it skipped the comparison.
A mismatch leaves the old hook in place. Check the listed files.

If you changed the policy on purpose, review it and name it with
`tg upgrade -policy PATH`. The upgrade then prints both policy hashes and
accepts the new one. The log itself must still be intact.

Policies that use `sql_classify` or `reversibility` need replacement before
upgrade. Put the [replacement](../policies/README.md) in a new file or folder,
because the old hook cannot read version 2 policies. Preview the change with
`tg upgrade -policy PATH` and repeat the command with `-apply`. The old policy
stays in place for undo.

To restore the old entry, keep the old program and policy available and run

```sh
tg upgrade -undo
tg upgrade -undo -apply
```

If undo stops halfway through, repeat the command with `-apply`.

## Remove the hook

```sh
tg unprotect claude
tg unprotect claude -apply
```

Use `codex` or `antigravity` for the other agents. If you selected a custom
settings file with `-config`, use the same flag for status, upgrade and removal.
When settings are unchanged, removal restores the original file or removes
the file Tool Guard created. If you edited the settings, removal keeps your
other entries. If removal stops halfway through, repeat it with `-apply`.
Policies, prepared rules, backups and logs stay on disk.
