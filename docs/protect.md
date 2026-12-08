# Protect a coding agent

`tg protect` safely manages a coding agent's pre-tool hook. The first native
target is Claude Code 2.1.139 or newer; that version introduced shell-free
exec-form hooks. Codex, Junie, `agy`, and MCP wrapping are not yet native
targets.

## Preview, apply, and verify

```sh
tg protect claude
tg protect claude -apply
tg status claude
```

Preview is the default. It prints the target paths and complete proposed JSON
without writing anything. `-apply` performs the change.

The managed hook stores the current absolute `tg` executable in `command` and
the following values in a separate `args` array:

```text
hook -policy <absolute-policy> -agent-id tool-guard-claude \
  -protect-path <absolute-selected-settings.json> \
  -protect-path <absolute-pristine-backup> \
  -protect-path <absolute-managed-state> \
  -protect-path <absolute-audit-directory> \
  -protect-read-path <absolute-policy> \
  -protect-read-path <absolute-managed-state> \
  -protect-read-path <absolute-pristine-backup> \
  -protect-read-path <absolute-audit-directory> \
  -protect-self \
  -fail-closed-tools bash,powershell,write,edit,notebookedit \
  -audit-log <absolute-audit-log>
```

The default installation creates:

| Artifact | Default path |
|---|---|
| Claude settings | `~/.claude/settings.json` |
| Starter policy | `<managed root>/policies/coding-agent-baseline.yaml` |
| Audit chain | `<managed root>/audit/claude.jsonl` |
| Pristine backup | `~/.claude/settings.json.tool-guard.bak` |
| Managed state | `~/.claude/settings.json.tool-guard-state.json` |

### Where the managed root lives

The managed root is `<platform config directory>/tool-guard`, resolved through
the platform config-directory API (Go's `os.UserConfigDir`):

| OS | Native managed root |
|---|---|
| Linux / BSD | `$XDG_CONFIG_HOME/tool-guard` (default `~/.config/tool-guard`) |
| Windows | `%AppData%\tool-guard` |
| macOS | `~/Library/Application Support/tool-guard` |

Precedence, in order:

1. Explicit `-policy` always wins — the managed root only decides *defaults*.
2. **Existing install:** a default re-`protect` reuses the absolute policy
   and audit paths recorded in the managed state, so an already-protected
   profile never moves — a customized policy is kept and the audit chain
   continues — regardless of how the root would resolve today. `status` and
   `unprotect` perform no root resolution at all — they operate on the
   config-adjacent state and its recorded absolute paths, so an explicit
   `-config` works even with no home or config-root environment variables
   set.
3. **Legacy discovery (fresh resolution only):** if `~/.config/tool-guard`
   shows evidence of a pre-0.6.0 install — a real `policies/` or `audit/`
   subdirectory; an empty directory or a symlink does not count — and the
   native root does not exist, the legacy root keeps being used.
4. Otherwise the native root is used. If the platform root cannot be resolved
   at all (e.g. `%AppData%` unset, or a relative `XDG_CONFIG_HOME`), protect
   fails with the resolution error unless an evidenced legacy install exists —
   a fresh install is never silently created in the legacy location.

On Linux with `XDG_CONFIG_HOME` unset the native and legacy roots are the
same directory, so nothing moves. To migrate a legacy install to the native
root, run `tg unprotect claude -apply`, move (or delete)
`~/.config/tool-guard` to the native location, and run
`tg protect claude -apply` again — removing the managed state is what lets
the root re-resolve. Reversibility does not depend on root resolution: the
pristine backup and managed state sit next to the Claude settings file, and
the state records absolute paths.

This exec form does not depend on Bash, PowerShell, or shell quoting, including
when paths contain spaces. A default-profile install detects Claude Code and
refuses versions older than 2.1.139. Passing an explicit `-config` is the
advanced/test-profile path and bypasses local Claude installation detection.

Configuration and state writes are atomic. On POSIX systems files are mode
`0600` and Tool Guard-created parent directories are mode `0700`. On Windows,
files inherit the user-profile ACLs; Go permission bits do not create Windows
ACLs. The selected binary must exist and be executable; the selected policy
must parse and pass engine validation before the hook is activated.

## Safety and reversibility

- Existing settings and unrelated hook entries are preserved.
- Repeating `protect ... -apply` adds no duplicate entry.
- The first pre-install backup is never overwritten.
- The generated protected paths block writes to Claude settings, managed state,
  the pristine backup, and the audit directory (including rotation siblings).
- The generated read-protected paths block READING those same four artifacts.
  Writing the policy is the classic escalation; reading it tells the agent
  which shapes the guard does not catch.
- `-protect-self` additionally blocks the agent from writing its policy source.
- Consequential tools fail closed if policy loading or evaluation fails.
- Before each append, the hook verifies the complete existing hash chain under
  its append lock. An invalid chain or persistence failure is reported on
  stderr without changing the already-made tool decision.

Rollback is also preview-first:

```sh
tg unprotect claude
tg unprotect claude -apply
```

If the settings file is unchanged since installation, Tool Guard restores the
original bytes and permissions from the pristine backup. If settings changed
after installation, it removes only its managed command and preserves those
later user changes. If the managed marker is missing, rollback refuses to
alter the file.

## How the path floor reads a shell command

A protected path blocks a write that reaches it. The floor follows the parts of a
command a shell would treat as a target: redirections, copy and move operands,
`tee`, `install`, `sed -i`, and a name the command itself assigned to a literal
path. What it cannot read, it refuses, so an unusual command is a denial rather
than a pass. Three reading rules are worth knowing, because they decide what
looks like a path:

- **A bracket expression matches one character**, and also its own text, because
  a pattern that matches no file stays literal in the shell. So
  `echo x > ~/.claude/settin[a]gs.json` and `echo x > ~/.claude/settings.jso[n`
  are denied, and a quoted regular expression such as `rg '[a-z-]+:$' notes.md`
  is not a file-name pattern and is not. A collating element, a POSIX class like
  `[[:alpha:]]`, a zsh `#` after a bracket, and an expansion inside a bracket are
  read wide instead, which can interrupt a command that reaches nothing.
- **A `#` starts a comment only after a space, a tab, a newline, or at the start
  of the command**, which is narrower than the tokenizer's own word starts. A
  comment that names a protected path still counts: a check that follows quoting
  closely enough to know a `#` is a comment is a check a quoting bug can blind.
- **An assigned name is resolved only for a plain leading `NAME=literal`**, and
  the reading is dropped when the command assigns `IFS` or another special name,
  runs text with `eval` or `source`, or holds a substitution, a here-document or
  an unbalanced quote. A write through such a name is judged unresolved and
  refused.

Two interruptions remain measured and accepted. `tr '[:alpha:]' '[:digit:]' < f`
and a pattern that holds quotes inside a bracket, such as
`rg -o "model[\"']?[:=] ?[\"']?gpt-[a-z0-9.-]+" review.log`, are read as
file-name patterns, because the text of a word is read without tracking quotes —
the same reading that catches a path written inside a string another program
executes. And a command with more directories than the check reads is denied
(`a command too large to check`), which is a fixed budget, not a judgment.

## Read mediation

An agent CLI's "path is outside allowed working directories" prompt is a
permission default, not a boundary. A PreToolUse answer replaces it, and it does
not constrain a shell command: measured on a current Claude Code without its
sandbox, a `cat` of a file outside every allowed working directory put the
content in front of the model while the same file read through the Read tool
was stopped. Other CLIs, and Claude's own optional sandbox, were not measured.
Tool Guard therefore governs reads itself, in two layers:

| Layer | What it is | Who can turn it off |
|---|---|---|
| `read_classify` in the policy | Deny or ask on a read/search whose target falls outside the roots you allow, or inside a prefix you deny | A policy edit — so keep the policy file read-protected |
| `-protect-read-path` on the hook | Unconditional pre-policy deny for a read tool, a search rooted above the path, or a shell command that names it | Only the hook arguments, which the agent cannot write |

The starter policy installs a `read_classify` rule that denies reading the
credential directories under the installing user's home (`~/.ssh`, `~/.aws`,
`~/.gnupg`, `~/.config/gh`, the Claude credentials file) and a rule that asks
before the agent reads the guard's rulebook or the agent's own settings and hook
files — narrowed to those files, because the whole of `~/.claude` would have
asked on every memory file and skill the agent reads.

The generated hook arguments read-protect the same credential directories, not
only the guard's own policy, state, backup and audit paths. A policy deny is
judged by the policy engine; an operator floor denies before any policy runs, so
a credential rule that only lives in the policy layer is weaker than it looks.
The credential paths now appear in the hook arguments of a fresh install, and of
an existing install that re-runs `tg protect -apply` — which is a binary upgrade
effect to know about, separate from any policy edit.

In the `examples/coding-agent-guard` wiring the same floor is a file, not a flag:
the wrapper reads `~/.tool-guard/protect-read-paths` (override with
`TG_PROTECT_READ_FILE`) and passes each line to `tg hook` as `-protect-read-path`.
The installer writes to it when you pass `--protect-read /abs/path`. That list
starts empty, unlike the write floor's built-in set. A read floor can only deny,
never escalate, and an agent that was just blocked — and the person reading the
audit log with it — needs to open the policy file that blocked it. So the
guard's own files stay readable and write-denied in that wiring. If you want a
human answer before the agent reads the rulebook, use the starter policy or a
`read_classify` rule with `effect: escalate`, and keep the file floor for
material no agent should ever see.

The two wirings differ on purpose. The managed install puts the guard's own
policy, state, backup and audit paths on the read floor: there the guard is a
control plane, and a rule set an agent can read is a rule set it can aim at. The
example wiring leaves them readable, because an agent that was just blocked and a
person debugging a hook need to see the rule. Both are defensible; pick one and
say so in your deployment notes. `--protect-read` is how you move the example
wiring toward the managed posture.

```yaml
  - rule_id: review-reads-outside-the-checkouts
    rule_type: path
    conditions:
      read_classify:
        require:
          allowed_path_prefixes:
            - /home/me/workspace
          shell_allowed_path_prefixes:
            - /home/me/workspace
    effect: escalate
    citation:
      excerpt: "A read outside the authorized checkouts needs a human answer."
```

It does **not** install an allow-list of project roots, because the installer
cannot know your checkouts, and a wrong root interrupts ordinary work: with only
`/home/me/workspace` allowed, `ls /tmp/build` asks. That is the cost of the rule,
and it is why confinement ships commented out in the shipped policy and absent
from the starter.

Write the leaf bare, in a policy whose `scope.tool_groups` covers both `shell`
and `filesystem`. Do not gate it with `tool_group == filesystem`: that excludes
the shell arm of the same rule, and an agent stopped at one door reruns the read
through the other. Keep both prefix lists; they govern the two call shapes.

Keep both lines. `allowed_path_prefixes` governs the read tools; an agent whose
search is stopped there commonly reruns it as `grep` inside a shell, and
`shell_allowed_path_prefixes` is what closes that fallback.

Two limits are worth knowing before you write that rule:

- **A shell command is judged by mention, not by containment.** `cat`, `rg`, an
  editor, or a one-liner opens the same file a read tool would, and a directory
  envelope never stopped it. A `read_classify` rule with `denied_path_prefixes`
  fires when the command text *names* such a path; `allowed_path_prefixes` does
  not apply to shell text, because containment cannot be read off a command
  line — use `shell_allowed_path_prefixes` for shell confinement, and keep its
  effect at `escalate`. `-protect-read-path` applies the denied-mention rule
  unconditionally, so keep its prefixes narrow — an innocuous `ls` of a
  protected directory is denied too.
- **A search is judged by reachability, in both directions.** A scope (a
  `Grep` path, a `Glob` pattern, an `ls` directory, a recursive `grep -r` in a
  shell) fires when it sits under a denied prefix OR when a denied prefix sits
  under it. `Grep{path:"/repo"}` with `/repo/keys` denied is a read of
  `/repo/keys`. A prefix written as a shape (`/**/.ssh`) is the case a
  recursive search cannot be matched against.
- **Reads fail open on a guard error, writes do not.** The generated install
  lists the consequential tools in `-fail-closed-tools`; a read that the guard
  could not evaluate is allowed and recorded, because failing closed on reads
  breaks ordinary coding-agent work. The audit record shows the error. The
  operator floor does not fail open: a `-protect-read-path` check that panics or
  runs past its budget denies. Add the read tool names to `-fail-closed-tools`
  if you want the policy layer to fail closed for reads as well, and expect
  interrupts when the guard is misconfigured.

## Overrides

Use explicit paths for testing or a custom policy:

```sh
tg protect claude \
  -config /absolute/path/settings.json \
  -policy /absolute/path/policy.yaml \
  -tg /absolute/path/tg
```

All generated command paths are absolute. `status` accepts `-config`, verifies
that the managed executable and policy remain usable, and reports
`executable_ok` and `policy_ok`. Both mutating verbs require `-apply`.
