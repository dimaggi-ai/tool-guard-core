#!/bin/bash
# guard-hook.sh HARNESS: the one PreToolUse hook that install.sh wires into
# every harness. HARNESS is claude, codex or antigravity. It selects the output
# dialect and the escalation handling that docs/support-matrix.md records for
# that harness. The harness config files call the zero-argument wrappers next
# to this file (claude-code-hook.sh, codex-hook.sh, antigravity-cli-hook.sh).
#
# The script always exits 0 and always prints one JSON decision. When it cannot
# run tg, or tg prints no decision, it prints a deny in the dialect the harness
# reads.
#
# Environment (all optional):
#   TG_BIN               tg binary             default <repo>/bin/tg
#   TG_POLICIES          policy directory      default ../policies (five files)
#   TG_POLICY_FILE       one policy file; when set it replaces TG_POLICIES
#   TG_STATE_DIR         state directory       default $HOME/.tool-guard
#   TG_AUDIT_LOG         audit log file        default $TG_STATE_DIR/hook-audit-<UTC date>.jsonl
#   TG_PROTECT_FILE      protected paths, one absolute path per line
#                                              default $TG_STATE_DIR/protect-paths
#   TG_PROTECT_READ_FILE protected READ paths, one absolute path per line.
#                                              Default file, no default entries.
#   TG_PROTECT_BASELINE  0 turns off the built-in protected paths (the write
#                        floor; the read floor has no built-in entries)
#   TG_ESCALATE_AS       ask or deny; default ask for claude, deny for codex
#                        and antigravity (docs/support-matrix.md records
#                        antigravity executing after ask and force_ask)
#   TG_AGY_ESCALATION    force_ask or ask: the word an escalation takes in
#                        the antigravity dialect; default force_ask
#   TG_UNKNOWN_TOOLS_DENY  1 denies a tool that no loaded policy names
#   TG_AUDIT_REQUIRED    1 denies an allowed or asked call whose audit record
#                        cannot be written (tg hook -audit-required)
set -uo pipefail

# Strip user-writable directories (such as ~/.local/bin) from PATH before
# invoking any helper, while preserving system directories already present on
# PATH. Prevents a planted binary on a user PATH from hijacking the hook.
safe_path=""
IFS=: read -ra _path_parts <<<"${PATH:-/usr/local/bin:/usr/bin:/bin}"
for _dir in "${_path_parts[@]}"; do
  case "$_dir" in
    /usr/local/bin|/usr/bin|/bin|/opt/homebrew/bin)
      safe_path="${safe_path:+$safe_path:}$_dir"
      ;;
  esac
done
PATH="$safe_path"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
harness="${1:-}"

TG_BIN="${TG_BIN:-$here/../../../bin/tg}"
TG_POLICIES="${TG_POLICIES:-$here/../policies}"
TG_STATE_DIR="${TG_STATE_DIR:-$HOME/.tool-guard}"
TG_AUDIT_LOG="${TG_AUDIT_LOG:-$TG_STATE_DIR/hook-audit-$(date -u +%Y-%m-%d).jsonl}"
TG_PROTECT_FILE="${TG_PROTECT_FILE:-$TG_STATE_DIR/protect-paths}"
TG_PROTECT_READ_FILE="${TG_PROTECT_READ_FILE:-$TG_STATE_DIR/protect-read-paths}"

case "$harness" in
  claude)
    dialect=claude
    escalate="${TG_ESCALATE_AS:-ask}"
    ;;
  codex)
    dialect=claude
    escalate="${TG_ESCALATE_AS:-deny}"
    ;;
  antigravity)
    dialect=antigravity
    escalate="${TG_ESCALATE_AS:-deny}"
    ;;
  *)
    dialect=unknown
    escalate=deny
    ;;
esac

# static_deny REASON: answer without tg. REASON must contain no double quote
# and no backslash, because it is placed in JSON without escaping.
static_deny() {
  cat >/dev/null
  echo "guard-hook: $1" >&2
  case "$dialect" in
    antigravity)
      printf '{"decision":"deny","reason":"%s"}\n' "$1"
      ;;
    claude)
      printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1"
      ;;
    *)
      printf '{"decision":"deny","reason":"%s","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$1" "$1"
      ;;
  esac
  exit 0
}

if [ "$dialect" = unknown ]; then
  static_deny "Tool Guard hook could not run: first argument must be claude, codex or antigravity"
fi
if [ ! -x "$TG_BIN" ]; then
  static_deny "Tool Guard hook could not run: tg binary missing (set TG_BIN)"
fi

args=(hook)
if [ -n "${TG_POLICY_FILE:-}" ]; then
  [ -f "$TG_POLICY_FILE" ] || static_deny "Tool Guard hook could not run: policy file missing (TG_POLICY_FILE)"
  args+=(-policy "$TG_POLICY_FILE")
else
  [ -d "$TG_POLICIES" ] || static_deny "Tool Guard hook could not run: policy directory missing (TG_POLICIES)"
  args+=(-policy-dir "$TG_POLICIES")
fi

args+=(-mode enforcement -dialect "$dialect" -escalate-as "$escalate")
if [ "$dialect" = antigravity ] && [ -n "${TG_AGY_ESCALATION:-}" ]; then
  args+=(-antigravity-escalation "$TG_AGY_ESCALATION")
fi
if [ "${TG_UNKNOWN_TOOLS_DENY:-0}" = 1 ]; then
  args+=(-unknown-tools-deny)
fi
args+=(-fail-closed-tools bash,powershell,write,edit,notebookedit)
args+=(-fail-closed-groups shell,filesystem_writes,network_egress)

if mkdir -p "$(dirname "$TG_AUDIT_LOG")" 2>/dev/null; then
  args+=(-audit-log "$TG_AUDIT_LOG")
fi
# Without -audit-log (the directory could not be created) this is a flag
# error, and tg hook then denies every call: the record is required.
if [ "${TG_AUDIT_REQUIRED:-0}" = 1 ]; then
  args+=(-audit-required)
fi

protect=()
if [ "${TG_PROTECT_BASELINE:-1}" != 0 ]; then
  protect+=("$here" "$TG_STATE_DIR" "$TG_BIN")
  protect+=("${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json")
  protect+=("${CODEX_HOME:-$HOME/.codex}/hooks.json")
  protect+=("$HOME/.gemini/config/hooks.json")
  if [ -n "${TG_POLICY_FILE:-}" ]; then
    protect+=("$TG_POLICY_FILE")
  else
    protect+=("$TG_POLICIES")
  fi
fi
if [ -f "$TG_PROTECT_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    protect+=("$line")
  done < "$TG_PROTECT_FILE"
fi
if [ "${#protect[@]}" -gt 0 ]; then
  for p in "${protect[@]}"; do
    args+=(-protect-path "$p")
  done
fi

# The read floor, from its own file. -protect-path deliberately lets read-only
# tools through, which is right for a file the agent must not tamper with and
# wrong for a secret: an agent that cannot write a key file can still read it
# into its context. The two floors therefore take two lists, and the read list
# starts EMPTY on purpose. A path on it is denied with no policy in sight, so it
# is for material no agent should ever see (credential stores, key trees). The
# guard's own files stay readable: an agent, and the person debugging it, must
# be able to read the rule that blocked something. Writes to them stay denied.
readFloor=()
if [ -f "$TG_PROTECT_READ_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    readFloor+=("$line")
  done < "$TG_PROTECT_READ_FILE"
fi
if [ "${#readFloor[@]}" -gt 0 ]; then
  for p in "${readFloor[@]}"; do
    args+=(-protect-read-path "$p")
  done
fi

# tg hook always exits 0 and prints one decision. A binary at TG_BIN that exits
# non-zero, prints nothing, or prints malformed JSON would leave the harness
# without an answer, and a harness that reads no answer runs the tool.
# python3 runs with -I (isolated mode) from the sanitized system PATH above so
# neither a planted binary nor user site-packages can forge an allow decision.
py_bin="$(type -P python3 2>/dev/null || true)"
if [ -z "$py_bin" ] || [ ! -x "$py_bin" ]; then
  static_deny "Tool Guard hook could not run: python3 missing on system PATH"
fi
out="$("$TG_BIN" "${args[@]}" | "$py_bin" -I -c '
import json
import sys

def reject_constant(value):
    raise ValueError(value)

try:
    raw = sys.stdin.buffer.read().decode("utf-8")
    doc = json.loads(raw, parse_constant=reject_constant)
    valid = False
    if isinstance(doc, dict):
        if sys.argv[1] == "antigravity":
            valid = doc.get("decision") in ("allow", "deny", "ask", "force_ask")
        else:
            output = doc.get("hookSpecificOutput")
            valid = (isinstance(output, dict)
                     and output.get("hookEventName") == "PreToolUse"
                     and output.get("permissionDecision") in ("allow", "deny", "ask"))
    if not valid:
        sys.exit(1)
    sys.stdout.write(raw)
except (ValueError, TypeError):
    sys.exit(1)
' "$dialect" 2>/dev/null)"
rc=$?
if [ "$rc" -ne 0 ]; then
  static_deny "Tool Guard hook could not run: tg printed no decision"
fi
printf '%s\n' "$out"
exit 0
