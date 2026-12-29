// Integration tests use the compiled rules and hook from make build.
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import guardPlugin from "./toolguard.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const tgBin = process.env.TG_TEST_BIN ?? path.join(repoRoot, "bin", "tg");
const hookBin = path.join(path.dirname(tgBin), "tg-hook");
const root = fs.mkdtempSync(path.join(os.tmpdir(), "tg oc "));
test.after(() => fs.rmSync(root, { recursive: true, force: true }));

const denyPolicy = `policy_id: oc-deny-test
name: oc-deny-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [bash]
  tool_groups: [shell]
rules:
  - rule_id: deny-rm
    conditions:
      field: parameters.command
      operator: regex
      value: 'rm '
    effect: deny
    citation: {document_id: d, excerpt: "no rm"}
`;

const escalatePolicy = `policy_id: oc-escalate-test
name: oc-escalate-test
version: 1
status: approved
mode: enforcement
scope:
  tool_names: [bash]
  tool_groups: [shell]
rules:
  - rule_id: review-git
    conditions:
      field: parameters.command
      operator: regex
      value: 'git '
    effect: escalate
    effect_config:
      severity: medium
      escalate_to: human
      timeout_minutes: 15
    citation: {document_id: d, excerpt: "git needs review"}
`;

// Awaits fn before restoring, so an async hook body still sees the variables.
async function withEnv(vars, fn) {
  const saved = {};
  for (const [key, value] of Object.entries(vars)) {
    saved[key] = process.env[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    return await fn();
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

function rules(policy, onAllow = "pass") {
  const dir = fs.mkdtempSync(path.join(root, "tg-oc-policy-"));
  fs.writeFileSync(path.join(dir, "policy.yaml"), policy);
  fs.writeFileSync(path.join(dir, "install.yaml"), `install_version: 1
policies: [policy.yaml]
agents: {claude: {agent_id: opencode}}
on_allow: ${onAllow}
log: audit.jsonl
`);
  execFileSync(tgBin, ["apply", "-dir", dir]);
  return path.join(dir, "active.tgp");
}

async function guardHooks(cwd) {
  return await guardPlugin({ directory: cwd });
}

test("allowed call passes through", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: rules(denyPolicy) }, async () => {
    await hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } });
  });
});

test("denied call throws with the rule name", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: rules(denyPolicy) }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "rm -rf /tmp/anything" } }),
      (err) => {
        assert.match(err.message, /Tool Guard: bash blocked/);
        assert.match(err.message, /no rm/);
        return true;
      },
    );
  });
});

test("escalate blocks and records the rule in the audit log", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: rules(escalatePolicy) }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "git push origin main" } }),
      (err) => {
        assert.match(err.message, /Tool Guard: bash blocked/);
        const audit = path.join(path.dirname(process.env.TG_RULES), "audit.jsonl");
        const trace = JSON.parse(fs.readFileSync(audit, "utf8"));
        assert.equal(trace.applied_rule_results[0].rule_id, "review-git");
        return true;
      },
    );
  });
});

test("ask verdict stops the call instead of passing through", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: rules(escalatePolicy) }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "git push origin main" } }),
      (err) => {
        assert.match(err.message, /requires human review and was not run/);
        assert.match(err.message, /git needs review/);
        return true;
      },
    );
  });
});

test("missing tg-hook binary fails closed", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_HOOK: "/nonexistent/tg", TG_RULES: rules(denyPolicy) }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
      /Tool Guard: bash blocked\. Tool Guard could not evaluate/,
    );
  });
});

test("missing compiled rules fails closed", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const empty = fs.mkdtempSync(path.join(root, "tg-oc-empty-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: path.join(empty, "active.tgp") }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
      /Tool Guard: bash blocked/,
    );
  });
});

// Simulate malformed replies that the real hook never sends.
function stubTg(reply, action = "") {
  const dir = fs.mkdtempSync(path.join(root, "tg-oc-stub-"));
  const bin = path.join(dir, "tg.mjs");
  fs.writeFileSync(
    bin,
    `#!/usr/bin/env node\n${action}process.stdin.resume();\nprocess.stdin.on("end", () => process.stdout.write(${JSON.stringify(reply)}));\n`,
    { mode: 0o755 },
  );
  return bin;
}

const noDecisionReplies = [
  ["an empty object", "{}"],
  ["null", "null"],
  ["an empty decision", JSON.stringify({ hookSpecificOutput: { permissionDecision: "" } })],
  ["the top-level decision shape", JSON.stringify({ decision: "allow", reason: "x" })],
];

for (const [name, reply] of noDecisionReplies) {
  test(`a reply with no decision (${name}) stops the call`, async () => {
    const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
    const hooks = await guardHooks(cwd);
    await withEnv({ TG_HOOK: stubTg(reply), TG_RULES: rules(denyPolicy) }, async () => {
      await assert.rejects(
        () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
        /Tool Guard: bash blocked\. Tool Guard returned no decision/,
      );
    });
  });
}

test("the plugin module exports only its default plugin", async () => {
  // OpenCode calls every exported function as a plugin.
  assert.deepEqual(Object.keys(await import("./toolguard.js")), ["default"]);
});

test("an unknown decision stops the call", async () => {
  const cwd = fs.mkdtempSync(path.join(root, "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  const reply = JSON.stringify({
    hookSpecificOutput: { permissionDecision: "defer", permissionDecisionReason: "later" },
  });
  await withEnv({ TG_HOOK: stubTg(reply), TG_RULES: rules(denyPolicy) }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
      /Tool Guard: bash blocked\. later/,
    );
  });
});

test("the explicit approval setting also passes the call", async () => {
  const hooks = await guardHooks(root);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: rules(denyPolicy, "approve") }, async () => {
    await hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } });
  });
});

test("filePath and patchText reach the protected file checks", async () => {
  const hooks = await guardHooks(root);
  const file = rules(denyPolicy);
  await withEnv({ TG_HOOK: hookBin, TG_RULES: file }, async () => {
    for (const [tool, args] of [["write", { filePath: file }], ["apply_patch", { patchText: `*** Begin Patch\n*** Delete File: ${file}\n*** End Patch` }]]) {
      await assert.rejects(() => hooks["tool.execute.before"]({ tool }, { args }), /protected/i);
    }
  });
});

for (const [name, stub] of [
  ["unreadable answer", stubTg("garbage")],
  ["crash", stubTg("", "process.kill(process.pid, 'SIGKILL');")],
  ["timeout", stubTg("", "setTimeout(() => {}, 31000);")],
]) {
  test(`${name} blocks a call`, async () => {
    const hooks = await guardHooks(root);
    await withEnv({ TG_HOOK: stub, TG_RULES: rules(denyPolicy) }, async () => {
      await assert.rejects(() => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }), /Tool Guard: bash blocked/);
    });
  });
}
