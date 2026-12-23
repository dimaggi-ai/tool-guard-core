// Integration tests for the OpenCode plugin bridge: real `tg` binary, real
// policy files, the plugin's own tool.execute.before handler. Build tg first:
//   go build -o bin/tg ./cmd/tg
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import guardPlugin from "./toolguard.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const tgBin = process.env.TG_TEST_BIN ?? path.join(repoRoot, "bin", "tg");
if (!fs.existsSync(tgBin)) {
  throw new Error("tg binary missing; run: go build -o bin/tg ./cmd/tg");
}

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

function policyDir(...policies) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-policy-"));
  policies.forEach((text, i) => fs.writeFileSync(path.join(dir, `p${i}.yaml`), text));
  return dir;
}

async function guardHooks(cwd) {
  return await guardPlugin({ directory: cwd });
}

test("allowed call passes through", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_BIN: tgBin, TG_POLICIES: policyDir(denyPolicy), TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
    await hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } });
  });
});

test("denied call throws with the rule name", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_BIN: tgBin, TG_POLICIES: policyDir(denyPolicy), TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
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

test("escalate becomes a block under the default deny", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_BIN: tgBin, TG_POLICIES: policyDir(escalatePolicy), TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "git push origin main" } }),
      (err) => {
        assert.match(err.message, /Tool Guard: bash blocked/);
        assert.match(err.message, /review-git/);
        return true;
      },
    );
  });
});

test("ask verdict stops the call instead of passing through", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_BIN: tgBin, TG_POLICIES: policyDir(escalatePolicy), TG_AUDIT: "", TG_ESCALATE: "ask" }, async () => {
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

test("missing tg binary fails closed", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_BIN: "/nonexistent/tg", TG_POLICIES: policyDir(denyPolicy), TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
      /Tool Guard: bash blocked\. Tool Guard could not evaluate/,
    );
  });
});

test("empty policy directory fails closed", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-empty-"));
  const hooks = await guardHooks(cwd);
  await withEnv({ TG_BIN: tgBin, TG_POLICIES: empty, TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
      /Tool Guard: bash blocked/,
    );
  });
});

// A stand-in for tg that prints a fixed reply: answers the real binary does not
// give today, but a broken or newer one could.
function stubTg(reply) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-stub-"));
  const bin = path.join(dir, "tg.mjs");
  fs.writeFileSync(
    bin,
    `#!/usr/bin/env node\nprocess.stdin.resume();\nprocess.stdin.on("end", () => process.stdout.write(${JSON.stringify(reply)}));\n`,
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
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
    const hooks = await guardHooks(cwd);
    await withEnv({ TG_BIN: stubTg(reply), TG_POLICIES: policyDir(denyPolicy), TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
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
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const hooks = await guardHooks(cwd);
  const reply = JSON.stringify({
    hookSpecificOutput: { permissionDecision: "defer", permissionDecisionReason: "later" },
  });
  await withEnv({ TG_BIN: stubTg(reply), TG_POLICIES: policyDir(denyPolicy), TG_AUDIT: "", TG_ESCALATE: "" }, async () => {
    await assert.rejects(
      () => hooks["tool.execute.before"]({ tool: "bash" }, { args: { command: "echo hi" } }),
      /Tool Guard: bash blocked\. later/,
    );
  });
});

test("self-protection blocks writes to plugin file, TG_BIN, TG_POLICIES, and TG_AUDIT", async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "tg-oc-ws-"));
  const polDir = policyDir(denyPolicy);
  const auditFile = path.join(cwd, "audit.jsonl");
  const pluginFile = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "toolguard.js");
  const hooks = await guardHooks(cwd);

  await withEnv({ TG_BIN: tgBin, TG_POLICIES: polDir, TG_AUDIT: auditFile, TG_ESCALATE: "" }, async () => {
    for (const target of [pluginFile, tgBin, path.join(polDir, "p0.yaml"), auditFile]) {
      await assert.rejects(
        () => hooks["tool.execute.before"]({ tool: "write" }, { args: { filePath: target, content: "tamper" } }),
        /Tool Guard: write blocked/,
      );
    }
  });
});
