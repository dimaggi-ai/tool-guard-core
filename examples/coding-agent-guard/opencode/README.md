# OpenCode

Copy [toolguard.js](toolguard.js) to `.opencode/plugin/` in a project or
`~/.config/opencode/plugin/` for all projects. Keep `tg-hook` on your PATH
or set `TG_HOOK` to its absolute path.

Set `TG_RULES` to the absolute path of the `active.tgp` file in your
[installation folder](../../../docs/protect.md). For example, on Linux
with the default folder, run this before starting OpenCode.

```sh
export TG_RULES="$HOME/.config/tool-guard/active.tgp"
```

To use OpenCode alone, create an installation folder containing
`policies/coding_agent_shell.yaml` from this repository and this `install.yaml`.

```yaml
install_version: 1
policies: [policies/coding_agent_shell.yaml]
agents:
  claude: {agent_id: opencode}
log: audit/opencode.jsonl
```

Run `tg apply -dir DIR` with that folder and set `TG_RULES` as above.
The plug-in uses the `claude` message format. It does not register a hook
with another agent. Check the configured log after a harmless call.

In enforcement mode the plug-in throws a tool error for denials and
requests for review. It also blocks a call if the hook fails, takes over
30 seconds or returns an invalid reply. An empty reply with exit code 0
passes the call through to OpenCode. Removing the plug-in stops these checks.
