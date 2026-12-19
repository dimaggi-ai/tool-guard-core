# Getting Started

Tool Guard Core is a single Go binary plus a YAML policy file. From a
clean checkout, the path to a working policy decision endpoint is five
commands.

## Prerequisites

- Go 1.26.0 or later (`go version`)
- `make`, `curl`, and `jq` (used by the build and the example assertion suites)
- (optional) Docker + Docker Compose for the postgres-attack and content-gen bundles
- (optional, for the content-gen / ollama-agent bundles) Ollama with `gemma4:e4b` pulled

## 1. Build the binaries

```sh
git clone https://github.com/dimaggi-ai/tool-guard-core
cd tool-guard-core
make build
```

Output:

```
bin/tg            # one-shot CLI; see docs/cli-reference.md for every command
bin/tg-proxy      # HTTP service: POST /evaluate, hash-chained audit log
bin/battle-test   # adversarial harness driving a local Ollama model
bin/example-chain # generator for the sample audit chain
```

The default builds are pure Go and statically linked (no cgo): `tg-proxy` is
~12 MB stripped (`-s -w`) and `tg` is ~23 MB stripped (including native
Sigstore/TUF release verification for `tg upgrade`).

## 2. Lint a policy

```sh
./bin/tg lint -policy policies/refund_cap.yaml
```

You will see two warnings - `scope-no-tool-group` and
`amount-without-semantic-check`. Both are intentional in this
quick-start file; they showcase how `tg lint` catches real bypass
classes before policies reach production. The `policies/refund_cap_strict.yaml`
sibling fixes both warnings.

Exit codes for `tg lint`:

| Exit | Meaning |
|---|---|
| 0 | No error-severity findings (warnings OK) |
| 6 | At least one error-severity finding |

## 3. Evaluate a tool call

```sh
./bin/tg evaluate \
  -policy policies/refund_cap.yaml \
  -call examples/call_over_cap.json
```

Output: a JSON `EvaluationResult` whose `decision` field is `denied`,
because the call's `parameters.amount = 1000` violates the policy's
`amount > 500` threshold. Exit code 3.

For a $85 refund (`call_under_cap.json`), the same command exits 0
with `decision: allowed`.

## 4. Run the HTTP proxy

```sh
./bin/tg-proxy \
  -listen 127.0.0.1:9090 \
  -policy-dir ./policies \
  -audit-log /tmp/decisions.jsonl &
```

POST a tool call to `/evaluate`:

```sh
curl -s -X POST -H 'Content-Type: application/json' -d '{
  "envelope_id":"env-001",
  "agent_id":"support-bot",
  "session_id":"sess-1",
  "org_id":"acme",
  "tool_name":"issue_refund",
  "tool_group":"monetary_outflow",
  "parameters":{"amount":1000,"reason":"Goodwill"}
}' http://127.0.0.1:9090/evaluate
```

The proxy's response is the same `EvaluationResult` as `tg evaluate`,
and every decision is appended to the SHA-256 hash-chained audit log
at `-audit-log`.

## 5. Verify the audit chain offline

```sh
./bin/tg verify -file /tmp/decisions.jsonl
```

Output:

```json
{
  "intact": true,
  "records": 1,
  "first_trace_id": "trc-...",
  "tail_hash": "sha256:..."
}
```

Flip one byte in the file and re-verify - `tg verify` reports the
exact line where the chain broke and exits 5.

Deleting the last records leaves a shorter chain that still verifies. To
detect that, keep `tail_hash` somewhere the agent cannot write, and pass it
to the next check:

```sh
./bin/tg verify -file /tmp/decisions.jsonl -expect-hash sha256:...
```

If no record in the log has that hash, the report is `intact: false` and
the exit code is 5.

## 6. Dry-run a policy set over a batch of calls

Before deploying a policy change, see what it would do to real traffic.
`tg simulate` runs the whole policy set against a JSONL file of envelopes
(one per line) and prints rule decisions, applied actions, and per-rule fire
counts:

```sh
./bin/tg simulate -policy-dir policies -calls yesterdays-calls.jsonl
```

```
Tool Guard simulate — 3 policies, 1000 calls
────────────────────────────────────────────────
  rule decisions (what policy logic concluded):
  allowed        942   94.2%
  flagged          6    0.6%
  escalated       21    2.1%
  denied          31    3.1%
             e.g. env-8831, env-9002, env-9114
────────────────────────────────────────────────
  applied actions (what would execute):
  allowed           942   94.2%
  allowed_shadow       0    0.0%
  flagged             6    0.6%
  escalated          21    2.1%
  denied             31    3.1%
────────────────────────────────────────────────
  rule fires (by policy_id@version/rule_id):
    pol-refund-cap@v1/rule-amount-cap          22  [deny]
    pol-refund-velocity@v1/rule-refund-1h-sum   9  [deny]
    ...
```

It uses the exact same engine as `tg evaluate` and the proxy, and reports both
the raw rule decision and the applied action. Add `-fail-on-deny` to exit 3
when any applied action is denied; in this CI-gating mode, an empty corpus or
malformed call records fail with exit 1 rather than passing vacuously or being
skipped. Use `-json` for machine-readable output, or `-calls -` to read from
stdin. Each JSON `rule_fires` row includes `policy_id`, `policy_version`, and
`rule_id`, so identical rule IDs in different policies remain distinct. A shadow-only deny
remains visible in the decision counts but does not fail the applied-action
gate because the call would proceed.

## 6b. Measure coverage — what fraction of calls is governed at all

`tg simulate` shows the *decisions and applied actions*; `tg coverage` shows the *blind spots* —
how many of your agent's tool calls have any governing policy versus pass only
because nothing governs them. It reads envelopes **or** decision traces, so you
can point it straight at an audit log:

```sh
./bin/tg coverage -policy-dir policies -calls audit-log.jsonl
```

```
Tool Guard coverage — 3 policies, 3705 tool calls
────────────────────────────────────────────────────────
  GOVERNED     3701   99.9%
  ungoverned      4    0.1%
  …
  coverage gaps (ungoverned tools, most frequent first):
    monitor    4 calls with no governing policy
```

`-min-coverage 90` exits 3 when coverage drops below the threshold (a CI gate
against a growing agent outrunning its policy); `-json` for machines.

## 7. Guard Claude Code with `tg protect`

The native workflow is preview-first and reversible:

```sh
./bin/tg protect claude
./bin/tg protect claude -apply
./bin/tg status claude
```

It merges one managed `PreToolUse` entry into `~/.claude/settings.json`,
preserves unrelated settings and hooks, installs a starter policy, enables
self-protection and consequential-tool fail-closed behavior, and records a
hash-chained audit log. Preview shows the complete proposed configuration and
writes nothing.

To remove it, preview and then apply rollback:

```sh
./bin/tg unprotect claude
./bin/tg unprotect claude -apply
```

See [protect.md](protect.md) for paths, overrides, backup behavior, and current
target support.

## 7b. Wire another agent with `tg hook`

`tg hook` is the command that `examples/coding-agent-guard/install.sh` wires
into each harness. It reads one PreToolUse JSON
object from stdin, evaluates it, and writes the hook response to stdout.
**Always exits 0** — the hook signals via JSON, never via exit code.

Add it to your Claude Code `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "",
        "hooks": [
          {
            "type": "command",
            "command": "/absolute/path/to/bin/tg hook -policy-dir /path/to/policies -protect-self -fail-closed-groups shell,filesystem_writes,network_egress"
          }
        ]
      }
    ]
  }
}
```

Key flags:

| Flag | Purpose |
|---|---|
| `-policy-dir DIR` | Load all `*.yaml` policies from this directory |
| `-policy FILE` | Load a single policy file (mutually exclusive with `-policy-dir`) |
| `-protect-self` | Deny writes to the policy dir and `$HOME/.claude` before policy evaluation; a policy cannot turn this off. The shell check has limits, see [operating.md](operating.md) |
| `-protect-path PATH` | Protect one exact prefix; repeat for multiple paths (preserves commas in names) |
| `-protect-paths P1,P2` | Additional prefixes to protect (comma-separated) |
| `-protect-read-path PATH` | Deny a READ (read / grep / glob / ls …) or a shell command that names this prefix, before policy evaluation; repeat per path. Write protection deliberately ignores read-only tool names, so this is the flag that closes "the agent cannot write `~/.ssh` but can read it" |
| `-protect-read-paths P1,P2` | Additional read-protected prefixes (comma-separated) |
| `-fail-closed` | Deny on any internal error (tooling glitch, bad policy load) |
| `-fail-closed-tools bash,powershell,write,edit,notebookedit` | Deny only these tools on error; others fail open |
| `-unknown-tools-deny` | Deny any tool_name not declared in `scope.tool_names` of a loaded enforcement policy — closes the gap where a new tool the agent starts calling matches no policy and is silently ungoverned |
| `-mode shadow\|enforcement` | Call-site default (default: enforcement). Enforcement-mode policies still block under `-mode shadow`; observe-only staging requires `mode: shadow` in policy YAML. |

`-protect-self` is the key insight: any deny rule you write inside the
policy can be edited away by the agent. `-protect-self` runs unconditionally
at the flag level and cannot be removed by an agent.

The read surface needs the same treatment twice over. First, the hook matcher
has to cover it: a matcher limited to shell and edit tools never sees `Read`,
`Grep` or `Glob`, so no policy can govern them. The example above uses an empty
matcher, which means every tool. Second, an agent CLI's own "path is outside
the allowed working directories" prompt is not a security boundary: it is a
permission default, and a PreToolUse answer replaces it. Tool Guard is the
policy authority inside whatever directory envelope the harness sets; it does
not widen that envelope, and it does not rely on the envelope to stop a shell
command from opening any file on the host.

> **What `tg hook` does on an internal error** (unparseable stdin, a policy
> that fails to load, an empty policy directory, an evaluator panic). Since
> 0.9.0, with no fail flag, it denies calls in the tool groups `shell`,
> `filesystem_writes` and `network_egress` and a payload it cannot parse,
> and allows the rest, such as reads. It prints the reason on stderr.
> `-fail-open` restores the 0.8 behaviour of allowing every call.
> `-fail-closed` denies every call. `-fail-closed-tools` and
> `-fail-closed-groups` replace the default lists with your own, so a tool
> or group you leave out of them fails open. The example above sets
> `-fail-closed-groups` to the same three groups as the default.

See `examples/coding-agent-guard/README.md` for the full wiring guide
covering Claude Code, OpenAI Codex, and Google Antigravity.

## Next steps

- Read [creating-policies.md](creating-policies.md) for the full YAML
  schema.
- Read [architecture.md](architecture.md) for how the engine, the
  audit chain, and the classifiers fit together.
- Explore the four example bundles: `examples/finance-cfo/`,
  `examples/business-ops/`, `examples/postgres-attack/`,
  `examples/content-gen/`. Each ships its own policies, test
  script, and README.
- For the multimodal Gemma classifier walk-through, see
  [content-gen-bundle.md](content-gen-bundle.md).
- For the Core / Enterprise boundary, see [oss-vs-enterprise.md](oss-vs-enterprise.md).
