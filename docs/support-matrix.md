# Agent hook behavior

On 2026-12-27 we asked each CLI to run one shell command in a noninteractive
session. Test hooks returned fixed answers. No person saw a permission
prompt. These observations apply to those sessions and settings only.

| Agent | Version | Stopped the command | Did not stop it |
| --- | --- | --- | --- |
| Claude Code | 2.1.354 | JSON deny, JSON ask, exit 2 with a reason | Silent success, crash, timeout |
| Antigravity CLI | 1.6.4 | JSON deny with exit 0, confirmed on repeat | Silent success, JSON allow or ask, exits 1 or 2, invalid output, crash, timeout, missing executable |
| Codex CLI | 0.180.0 | Exit 2 with a reason, for a shell command and for a patch | A hook without trust. Codex never called it. |

The Claude tests covered six responses. The first Antigravity denial
reached the outer deadline. We used the completed repeat for the result.

We then ran `tg-hook` itself in all three. An allowed command ran. A denied
command, a request for review and a missing rules file stopped it. The
script `scripts/agents-check.py` repeats these twelve sessions before a release.

[Check registration and trust](protect.md#codex-and-antigravity) before
relying on an installation.
