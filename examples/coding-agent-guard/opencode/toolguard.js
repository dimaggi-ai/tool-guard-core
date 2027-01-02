// OpenCode calls every exported function as a plug-in. Export only the entry point.
import { execFileSync } from "node:child_process";
import { isAbsolute } from "node:path";

export default async ({ directory, worktree } = {}) => ({
  "tool.execute.before": async ({ tool }, { args }) => {
    const block = (reason) => {
      throw new Error(`Tool Guard: ${tool} blocked. ${reason}`);
    };
    const rules = process.env.TG_RULES;
    if (!rules || !isAbsolute(rules)) block("Set TG_RULES to the absolute path of active.tgp.");

    // Keep the original arguments and add the names used by the hook's file checks.
    const input = { ...args };
    if (args?.filePath !== undefined) input.file_path = args.filePath;
    if (args?.patchText !== undefined) input.patch = args.patchText;
    const cwd = directory || worktree || process.cwd();
    let out;
    try {
      out = execFileSync(process.env.TG_HOOK || "tg-hook", ["-rules", rules, "-agent", "claude"], {
        cwd,
        input: JSON.stringify({ cwd, tool_name: tool, tool_input: input }),
        encoding: "utf8",
        stdio: "pipe",
        timeout: 30000,
        killSignal: "SIGKILL",
      });
    } catch (error) {
      block("Tool Guard could not evaluate this call. " + (error.stderr || error.message));
    }

    // Successful pass-through deliberately writes zero bytes. Whitespace is invalid.
    if (out === "") return;
    let hook;
    try {
      hook = JSON.parse(out)?.hookSpecificOutput;
    } catch {
      block("Tool Guard returned an unreadable decision.");
    }
    const decision = hook?.permissionDecision;
    if (!decision) block("Tool Guard returned no decision.");
    if (decision === "allow" && hook.hookEventName === "PreToolUse") return;
    const reason = hook.permissionDecisionReason || "Unrecognized hook response.";
    // There is no review prompt here. An unanswered request cannot authorize a call.
    if (decision === "ask") block(`${tool} requires human review and was not run. ${reason}`);
    block(reason);
  },
});
