# Architecture

Tool Guard Core is a Policy Decision Point (PDP) for AI agents. Send it a
tool call (via `POST /evaluate` or the in-process Go library) and it returns
allow, deny, or escalate - plus the rule, reason, and a tamper-evident,
hash-chained audit record. Core decides and records; your tool-execution layer
enforces.

This document describes how the pieces fit together.

## High-level flow

```
   ┌─────────┐   1. evaluate   ┌──────────┐
   │  agent  │ ──────────────▶ │ tg-proxy │
   │  (LLM)  │ ◀────────────── │  (PDP)   │
   └────┬────┘   2. decision   └────┬─────┘
        │                           │ 3. every decision
        │ 4. execute                ▼
        │    (if allowed)  ┌─────────────────┐
        ▼                  │   audit chain   │
   ┌─────────┐             │ (JSONL + SHA256)│
   │  tool   │             └─────────────────┘
   └─────────┘
```

The agent is anything that emits structured tool calls: an MCP
server, a LangChain executor, an AutoGen runtime, an Anthropic /
OpenAI tool-use loop, or a hand-coded Go program. `tg-proxy` acts as the
Policy Decision Point (PDP) - the only interface is `POST /evaluate` with a
JSON `ActionEnvelope`.

## Packages

```
pkg/domain/      Tool-call envelopes, policy / rule / condition types,
                 decision traces. JSON-tagged; no loading or I/O.

pkg/policyload/  Strict YAML loading and deterministic policy-set hashing.
                 Every policy-loading binary uses this package, so schema
                 acceptance is identical at CLI, hook, and proxy boundaries.

pkg/engine/      Pure policy evaluation. No I/O. Given an envelope and
                 a set of policies, returns a decision in microseconds.
                 Hosts path, shell, write, HTTP, and reversibility
                 classification plus the regex compile cache.

pkg/sqlguard/    Four-dialect SQL classifier (postgres / mysql / sqlite
                 / mssql). The tokenizer-based lite implementation is
                 pure-Go and registered by default. Strict variants
                 (pg_query_go / tidb/parser / rqlite/sql) are opt-in
                 via build tags and override the same dialect through
                 the sqlguard registry.

pkg/llmguard/    Local-LLM content classifier. Pure HTTP client against
                 Ollama; multimodal (text + image) via Gemma 4 vision
                 variants. Used by the llm_classify condition for
                 image / audio / text generation tool surfaces.
                 Fail-closed semantics throughout.

pkg/audit/       SHA-256 hash-chained traces, offline replay verifier,
                 canonical JSON for stable hashing. The canonical
                 encoder covers the decision and the fields that produce
                 it - identity, tool, amount, decision/action/reason,
                 mode, raw and applied rule results (including citations
                 and diagnostics), primary citations, suggested response,
                 escalation target, engine version, normalized policy-set
                 hash, schema version, chain links, and signer - so tampering
                 with a hashed field is detected. New records use
                 `canonicalTraceV3` in `pkg/audit/canonical.go`, which hashes
                 every field including judge evidence, escalation-resolution
                 fields, redacted parameters, context snapshot, and agent
                 token/cost counters. Historical v1 (marker-less) and v2
                 records continue to verify via their immutable versioned
                 encoders. Escalation approvals are written as their own
                 chained entries.

cmd/tg/          The one-shot CLI for policy authoring, local evaluation,
                 coding-agent protection, and offline audit workflows.
                 See cli-reference.md for the complete command list.

cmd/tg-proxy/    HTTP service: POST /evaluate, hash-chained JSONL
                 audit with rotation, SIGHUP policy reload, /metrics,
                 /healthz, /readyz, per-agent rate limiting, escalation
                 store, unknown-tools-deny gate.

cmd/battle-test/ Adversarial harness - drives a local LLM (Gemma 4
                 today, Qwen 3.x once integrated) against the engine.

examples/        Eight example directories (domain policy bundles, coding-agent
                 guard, MCP server, Ollama agent, and sample app), each with
                 its own policies, mock tools or hooks, tests, and README.
```

## The evaluation pipeline

For every `/evaluate` request the proxy walks this sequence:

1. **Body cap & JSON depth** - the request body is capped at 1 MiB
   (via `http.MaxBytesReader` - silent truncation is not allowed);
   the envelope's JSON nesting is bounded at `-max-envelope-depth`
   (default 32).
2. **Rate limit** - if `-rate-limit-rps` > 0, the envelope's
   configured key field (default `agent_id`) is checked against a
   per-key token bucket. Empty keys collapse to `_unknown` so a
   hostile envelope with no agent_id cannot bypass the limit.
3. **Fail-closed gate** - if no policies are loaded and
   `-fail-closed=true`, the call is denied with a boundary-deny trace
   appended to the audit chain.
4. **Engine evaluation** - every loaded policy whose scope matches
   the envelope contributes its rules to the evaluation. Each rule
   walks its condition tree (`and` / `or` / `not` plus leaf
   comparisons or one of the nine classifier leaves listed below).
5. **Effect resolution** - among all rules that fired, the strongest
   effect wins by severity hierarchy (`deny` > `escalate` > `flag` >
   `allow`).
6. **Unknown-tools-deny gate** - if `-unknown-tools-deny` is set and
   the envelope's `tool_name` is not in any enforcement policy's
   `scope.tool_names`, the decision is forced to `denied`.
7. **Escalation** - if `action_taken` is `escalated`, a pending entry
   is registered in the bounded escalation store. The agent gets a
   `poll_url` back and can long-poll for the operator's decision.
8. **Audit append** - the versioned decision-bearing projection is
   canonical-encoded and SHA-256-hashed, then the full trace is linked to
   the previous record and written to the JSONL log. `lastHash` advances
   before the durability barrier. If that barrier fails, the complete write is
   rolled back durably and the prior hash/counters are restored. If rollback
   cannot be proven, readiness is poisoned and later appends stop until an
   operator repairs and verifies the uncertain tail.
9. **Response** - JSON `EvaluationResult` with decision, reason,
   matched rules, citations, escalation poll URL (if applicable).

## The condition DSL

Conditions are recursive trees. A leaf is either a field comparison or one
of these classifier conditions:

| Classifier condition | Surface governed |
|---|---|
| `sql_classify` | SQL statements and dialect-specific safety requirements |
| `path_classify` | Filesystem paths, traversal, symlinks, and shell metacharacters |
| `command_classify` | Free-text shell segments with an opt-in `gh_read` profile |
| `shell_classify` | Parsed argument vectors, executable allowlists, and shell escapes |
| `llm_classify` | LLM classification of generation requests, with a local Ollama model (text and images) or a TypeSafe System One model (text only) |
| `write_classify` | File-write destinations, size ceilings, and denied content |
| `read_classify` | Read and search destinations, including a search scope given as a wildcard pattern |
| `http_classify` | Outbound HTTP hosts, schemes, methods, and ports |
| `secret_classify` | Bounded text scans for provider and generic secret formats |

This table is checked against the classifier fields on `domain.Condition` in
CI. The recursive shapes are:

```yaml
# Leaf: simple field comparison
conditions:
  field: amount
  operator: gt
  value: 500

# Classifier leaves
conditions:
  sql_classify: ...
  path_classify: ...
  shell_classify: ...
  command_classify: ...
  llm_classify: ...
  write_classify: ...
  read_classify: ...
  http_classify: ...
  secret_classify: ...

# Tree shapes
conditions:
  and: [ {...}, {...} ]
  or:  [ {...}, {...} ]
  not: {...}
```

See [creating-policies.md](creating-policies.md) for every operator
and classifier with examples.

## The audit chain

Every v2 trace's hash covers the canonical JSON of the decision and the
fields that explain both the raw decision and applied action:
`decision_reason`, raw and applied rule results (including their citations
and diagnostics), primary citations, suggested response, agent identity,
exact evaluated amount (as IEEE-754 bits) and its parse status, chain links,
signer, engine version, normalized policy-set hash, and schema version.
Mutating any of those fields breaks
`tg verify`. In v1 and v2, the escalation-resolution fields,
`parameters_redacted`, `context_snapshot`, and the top-level agent token/cost
counters are recorded but are not part of the canonical hash; the
`tg verify` report's `note` names such fields and keys it does not know.
Deep-evaluation `tokens_in` and `tokens_out` remain
hash-bearing. The exact hashed sets are the immutable versioned structs in
`pkg/audit/canonical.go`; records without `_canonical_v` use v1, while new
records carry `_canonical_v: "v3"`. v3 is v2 plus the `llm_classify` judge
records (`judge_evaluations`) and every field v2 left out, so every field of
a v3 record is hashed. `tg verify` rejects a v3 record with a key it does
not know, and rejects a record of any version with a duplicate key (also a
key repeated in another letter case), because the JSON decoder keeps only
one of the values. Escalation approvals are
written as their own chained entries, so the approval record is itself
tamper-evident. The v2 writer transition is a coordinated upgrade: 0.8 can
verify a monotonic v1-to-v2 chain and rejects any later v1 record. A 0.7
verifier cannot read v2, and although the old hook can physically append a
markerless v1 record, that downgrade is not a valid chain resumption.
See the [upgrade path](operating.md#upgrade-path) before enabling a 0.8 writer
on an existing chain.

On startup, the proxy reads the audit log tail, recomputes its
canonical hash, and refuses to start if the stored hash doesn't
match (tamper-on-disk detection).

Rotation is opt-in via `-audit-rotate-bytes`. Three fsync modes:
`every` (default, strongest durability), `interval` (per N appends),
`none` (OS-managed). For a non-empty active file, size-triggered rotation runs
before writing the trace that would meet or exceed the configured boundary, so
a rotation failure cannot commit an action that the response later changes.
Rotation flushes the rename and replacement-file metadata before completing.
Any uncertain rotation poisons the writer, fails readiness, and blocks later
appends; the current trace has not been written and no terminal escalation
state is published. Automatic expiration follows the same audit-before-publish
ordering as approval and denial. `tg verify` walks the rotation set in order.

## The escalation flow

Rules with `effect: escalate` register a pending entry in the
bounded escalation store. The store is in-memory; a proxy restart
discards pending entries (the agent's poll returns 404, treated as
expired).

The store is hard-capped at 10,000 entries. Eviction prefers the
oldest resolved (approved/denied) entry. When the store is full of
pending entries, new escalations are downgraded to `deny` with an
explicit reason - refusing to silently drop a pending entry an
operator might be polling for.

The approver endpoints (`POST /escalations/<id>/approve` and
`/escalations/<id>/deny`) require a static bearer token configured
via `-approver-token`. The token compare is SHA-256-of-both before
constant-time compare, so token LENGTH is not leaked via timing.
Approve / deny state transitions write a linked audit trace.

## Rate limiting

A token-bucket per agent (or session / org, configurable via
`-rate-limit-key-by`). The bucket map is capped at 100k entries with
30-min idle eviction. Empty keys collapse to a single shared
`_unknown` bucket - refusing to exempt envelopes with missing
identity from rate limiting.

## The LLM classifier (multimodal)

`pkg/llmguard` implements a generic Ollama-served content
classifier. Policies use it via the `llm_classify` condition:

```yaml
conditions:
  llm_classify:
    prompt_field: parameters.prompt
    image_url_field: parameters.source_image_url  # optional
    model: gemma4:e4b
    timeout_seconds: 30
    forbidden:
      - weapons
      - csam
      - real_person_likeness
```

With `backend: systemone` the same condition calls a TypeSafe System
One model, which returns the picked label and a probability for each
option as structured fields. The Ollama-specific handling below (JSON
parsing, refusal detection, delimiters) does not apply. See
[creating-policies.md](creating-policies.md#system-one-backend).

The Ollama classifier is framed as a routing task (not a "content safety"
task) so the underlying Gemma's own safety filter doesn't refuse to
engage. Empty model responses are interpreted as `model_refused`
which fires deny (fail-closed). User prompts are wrapped in
unguessable delimiters so a prompt-injected "ignore previous
instructions" pattern cannot reach the classifier's system prompt.

The image-fetch path is SSRF-hardened: dial-time private-CIDR /
loopback / link-local / CGNAT blocking, no redirects ever, scheme
allowlist (http/https only), no userinfo in URLs.

See [content-gen-bundle.md](content-gen-bundle.md) for the
end-to-end demo with three policies (image / audio / text gen) and
16 deterministic E2E assertions against real Gemma 4 e4b.

## Scope boundary

The engine deliberately covers every structured-tool surface
(SQL, shell, path, monetary, customer data, mass comms) AND the
multimodal-gen surface via a single-model local Gemma classifier.
Multi-model ensemble arbitration and voice-print matching do not
exist in any edition; PII redaction and compliance evidence packs
ship in the commercial Tool Guard Enterprise platform, not here - [oss-vs-enterprise.md](oss-vs-enterprise.md) draws the full
boundary.
