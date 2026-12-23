// Tool Guard as a pre-execution guard for OpenCode.
//
// OpenCode has no PreToolUse hook contract. Its plugin API fires
// `tool.execute.before` with the tool id and the arguments the tool is about to
// receive. This plugin hands that call to `tg hook` and throws when Tool Guard
// does not allow it: throwing is what stops the call, and the message reaches
// the model as the tool error, so the model sees which rule stopped it.
//
// A verdict of `ask` (TG_ESCALATE=ask) is also a stop, never a pass-through:
// the plugin has no way to put a question to a human, and a review decision
// that reached no reviewer must not read as an approval.
//
// The decision is made by the same engine, the same policy files and the same
// hash-chained audit log that guard the harnesses with native hooks. Nothing
// about the policy lives in this file.
//
// Install: copy this file into `<project>/.opencode/plugin/` (one checkout) or
// `~/.config/opencode/plugin/` (every checkout on this machine), then set the
// environment variables below in the shell that starts `opencode`.
//
//   TG_BIN       path to the tg binary                    (default: tg on PATH)
//   TG_POLICIES  directory of policy YAML files           (REQUIRED)
//   TG_AUDIT     hash-chained audit log file              (recommended)
//   TG_ESCALATE  deny (default) or ask                    (see the README)
//
// Failures are fail-closed: if `tg` cannot answer, loaded no policy, returned
// no decision, or returned a decision this file does not recognize, the call is
// stopped. toolguard.test.mjs covers each case.

import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_FILE = fileURLToPath(import.meta.url);

// Not exported: OpenCode calls every function a plugin module exports as a
// plugin, so the default export must be the only one.
function decide(cwd, toolName, args) {
  const TG = process.env.TG_BIN || "tg";
  const POLICIES = process.env.TG_POLICIES || "";
  const AUDIT = process.env.TG_AUDIT || "";
  const ESCALATE = process.env.TG_ESCALATE || "deny";
  // The payload is the Claude PreToolUse shape, which `tg hook` already speaks:
  // OpenCode's own argument names (command, filePath, content) are what the
  // engine's path and shell classifiers expect, so no renaming happens here.
  const payload = JSON.stringify({
    hook_event_name: "PreToolUse",
    cwd: cwd,
    tool_name: toolName,
    tool_input: args || {},
  });
  const argv = [
    "hook",
    "-policy-dir", POLICIES,
    "-mode", "enforcement",
    "-dialect", "claude",
    "-escalate-as", ESCALATE,
    // `tg hook` allows a call when it loaded no policy at all — a missing or
    // empty TG_POLICIES directory. An integration meant to gate every call must
    // not read that as an approval, so the guard answers deny instead.
    "-fail-closed",
    // Self-protection: prevent the agent from rewriting the plugin, the tg
    // binary, its policies, or its audit log.
    "-protect-path", PLUGIN_FILE,
  ];
  // A bare name is looked up on PATH, so there is no path to name here.
  if (TG.includes("/") || TG.includes(path.sep)) argv.push("-protect-path", path.resolve(TG));
  if (POLICIES) argv.push("-protect-path", POLICIES);
  if (AUDIT) argv.push("-audit-log", AUDIT, "-protect-path", AUDIT);

  let out;
  try {
    out = execFileSync(TG, argv, { input: payload, encoding: "utf8" });
  } catch (err) {
    return {
      decision: "deny",
      reason: "Tool Guard could not evaluate this call: " + (err && err.message ? err.message : String(err)),
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(out);
  } catch (err) {
    return { decision: "deny", reason: "Tool Guard returned an unreadable decision." };
  }
  // Without -dispatch, `tg hook -dialect claude` always names a decision. A
  // reply that names none is not an answer, so it must not become an allow.
  const hook = parsed && parsed.hookSpecificOutput;
  const decision = hook && hook.permissionDecision;
  if (typeof decision !== "string" || decision === "") {
    return { decision: "deny", reason: "Tool Guard returned no decision." };
  }
  return { decision: decision, reason: (hook && hook.permissionDecisionReason) || "" };
}

export default async (options) => {
  const cwd = (options && (options.directory || options.worktree)) || process.cwd();
  return {
    "tool.execute.before": async (input, output) => {
      const verdict = decide(cwd, input.tool, output.args);
      if (verdict.decision === "allow") return;
      // deny, ask, or any future decision string: only an explicit allow runs
      // the call. Unknown verdicts stop it so a newer tg cannot widen this.
      if (verdict.decision === "ask") {
        throw new Error(
          "Tool Guard: " + input.tool + " requires human review and was not run. " +
          verdict.reason +
          " An OpenCode plugin cannot prompt you; approve out of band, or keep TG_ESCALATE=deny.",
        );
      }
      throw new Error("Tool Guard: " + input.tool + " blocked. " + verdict.reason);
    },
  };
};
