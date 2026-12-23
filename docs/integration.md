# Integration Guide

Tool Guard Core ships in two shapes: a **runtime HTTP service**
(`tg-proxy`) and a **Go library** (`pkg/engine`, `pkg/audit`,
`pkg/domain`). Pick the shape that matches how your agent is built; the
underlying engine is identical and produces the same audit traces.

- **Runtime service** - your agent talks to `tg-proxy` over HTTP.
  Easiest to drop in, language-agnostic, lets you scale Tool Guard
  independently of your agent. This is what
  [`examples/sample-app/`](../examples/sample-app/) demonstrates.
- **Embedded library** - your Go agent calls `engine.Evaluator.Evaluate`
  directly. Zero network hop, you own the lifecycle. Best when the
  agent is already a Go service.

This guide covers both, plus how to wire the proxy into MCP servers,
LangChain, AutoGen, and the Anthropic / OpenAI tool-use loops.

---

## 1. Run `tg-proxy` next to your agent

The proxy is a single binary with zero external dependencies. It loads
YAML policies from a directory, exposes `POST /evaluate`, and appends
every decision to a JSONL audit log.

### 1.1 Minimal local run

```bash
make build       # produces ./bin/tg-proxy
./bin/tg-proxy \
  -listen :9090 \
  -policy-dir ./policies \
  -audit-log ./decisions.jsonl
```

Available flags:

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `:9090` | host:port to bind |
| `-policy-dir` | `./policies` | directory of `*.yaml` to load on startup and on SIGHUP |
| `-audit-log` | `./decisions.jsonl` | path to append the SHA-256 hash-chained JSONL |
| `-default-mode` | `enforcement` | Call-site default. `shadow` is observe-only only for policies whose YAML mode is also `shadow`; enforcement policies still block. |
| `-fail-closed` | `true` | return 503 from `/readyz` and fail closed in `/evaluate` when zero policies are loaded |

Endpoints:

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/evaluate` | body: `ActionEnvelope` JSON; returns `EvaluationResult` JSON |
| `GET` | `/healthz` | liveness; 200 OK if process is alive |
| `GET` | `/readyz` | readiness; 200 OK if policy requirements are met and the audit writer has not been poisoned |
| `GET` | `/policies` | list the policies currently loaded (debugging) |
| `GET` | `/metrics` | plain-text counters; scrape-friendly |
| `POST` | `/reload` | trigger a policy reload without restarting (also fires on `SIGHUP`) |

The proxy rolls a failed or short audit write back to its exact pre-write file
size and syncs that repair before accepting another append. If truncation,
sync, or size verification fails, the writer enters a sticky poisoned state:
later appends are rejected and `/readyz` returns 503 until an operator stops
the process, repairs and verifies the audit log, and restarts the proxy.

### 1.2 Make a request from any language

```bash
curl -X POST http://localhost:9090/evaluate \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "support-agent-v2",
    "session_id": "sess-001",
    "org_id": "acme",
    "tool_name": "issue_refund",
    "tool_group": "monetary_outflow",
    "parameters": {"amount": 1000, "reason": "Goodwill credit"}
  }'
```

An object in the request must not contain the same key twice. The proxy refuses
such a request with status 400.

Response (`HTTP 200`):

```json
{
  "decision": "denied",
  "action_taken": "denied",
  "decision_reason": "Denied by: [rule-amount-cap] ...",
  "effective_mode": "enforcement",
  "policies_matched": 2,
  "rules_evaluated": 3,
  "rules_triggered": 2,
  "rule_results": [{ "...": "..." }],
  "applied_rule_results": [{ "...": "..." }],
  "primary_citation": { "...": "..." },
  "applied_primary_citation": { "...": "..." }
}
```

`primary_citation` explains the aggregate raw decision. Use
`applied_primary_citation` and `applied_rule_results` when explaining the
action actually taken; these can differ when stricter shadow telemetry is
co-loaded with an enforcement policy.

In your agent code: call the tool when `action_taken` is `allowed`
(enforcement), `allowed_shadow` (shadow), or `flagged`. A `flag` effect
is a recorded near-miss - the call still proceeds, but the decision is
logged for review. `denied` means do not call the tool; `escalated`
means wait for human approval (see [escalation.md](escalation.md))
before calling it.

### 1.3 Systemd unit (Linux)

```ini
# /etc/systemd/system/tg-proxy.service
[Unit]
Description=Tool Guard Core HTTP proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tgproxy
Group=tgproxy
ExecStart=/usr/local/bin/tg-proxy \
  -listen 127.0.0.1:9090 \
  -policy-dir /etc/tg-proxy/policies \
  -audit-log /var/lib/tg-proxy/decisions.jsonl \
  -default-mode enforcement \
  -fail-closed=true
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/tg-proxy

[Install]
WantedBy=multi-user.target
```

Reload a new policy set without dropping requests:

```bash
sudo systemctl reload tg-proxy
```

### 1.4 Kubernetes (minimal)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: tg-proxy
spec:
  replicas: 2
  selector:
    matchLabels:
      app: tg-proxy
  template:
    metadata:
      labels:
        app: tg-proxy
    spec:
      containers:
        - name: tg-proxy
          image: tool-guard-core:0.9.0
          args:
            - -listen=:9090
            - -policy-dir=/etc/tg/policies
            - -audit-log=/var/lib/tg/decisions.jsonl
            - -fail-closed=true
          ports:
            - containerPort: 9090
          livenessProbe:
            httpGet: { path: /healthz, port: 9090 }
          readinessProbe:
            httpGet: { path: /readyz, port: 9090 }
          volumeMounts:
            - { name: policies, mountPath: /etc/tg/policies, readOnly: true }
            - { name: audit, mountPath: /var/lib/tg }
      volumes:
        - name: policies
          configMap: { name: tg-policies }
        - name: audit
          persistentVolumeClaim: { claimName: tg-audit }
---
apiVersion: v1
kind: Service
metadata:
  name: tg-proxy
spec:
  selector: { app: tg-proxy }
  ports:
    - port: 9090
      targetPort: 9090
```

The audit log is the source of truth for `tg verify`. Use a `PVC` for
durability across pod restarts, and rotate the log on a schedule that
matches your evidence-pack windows (per-day or per-week is typical).

> **Image note:** build the image locally from the repository `Dockerfile`
> (or the [minimal Dockerfile](#minimal-dockerfile) below) and push it to
> your cluster's container registry, then set `image:` to that reference.
> (Release workflows also push to `ghcr.io/dimaggi-ai/tool-guard-core`,
> which requires registry credentials unless the package is public.)

---

## 2. Embed the library in a Go service

If your agent is itself a Go service, skip the HTTP hop:

```go
package main

import (
    "context"
    "fmt"
    "io"
    "os"
    "sync"
    "time"

    "github.com/dimaggi-ai/tool-guard-core/pkg/audit"
    "github.com/dimaggi-ai/tool-guard-core/pkg/domain"
    "github.com/dimaggi-ai/tool-guard-core/pkg/engine"
    "github.com/dimaggi-ai/tool-guard-core/pkg/policyload"
)

// Guard wraps the engine and an append-only audit log writer.
// Construct it once at startup and reuse across requests; it is safe
// for concurrent use.
type Guard struct {
    eval      *engine.Evaluator
    policies  []domain.Policy
    auditFile *os.File
    auditMu   sync.Mutex
    auditErr  error
    lastHash  string
    auditNeedsSeparator bool
	engineVersion string
	policySetHash string
}

func NewGuard(policies []domain.Policy, logPath, engineVersion string) (*Guard, error) {
    if err := engine.ValidatePolicySet(policies); err != nil {
        return nil, fmt.Errorf("validate policy set: %w", err)
    }
	policySetHash, err := policyload.PolicySetHash(policies)
	if err != nil {
		return nil, fmt.Errorf("hash policy set: %w", err)
	}
    f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
    if err != nil {
        return nil, err
    }
    // VerifyChainFromReader rejects pruned chains. Read-only callers can opt
    // in with VerifyPrunedChainFromReader; writers must not resume them.
    report, err := audit.VerifyChainFromReader(f)
    if err != nil {
        _ = f.Close()
        return nil, fmt.Errorf("verify existing audit chain: %w", err)
    }
    if !report.Intact {
        _ = f.Close()
        return nil, fmt.Errorf("existing audit chain failed at line %d: %s",
            report.FirstFailureAt, report.FailureReason)
    }
    needsSeparator, err := audit.NeedsRecordSeparator(f)
    if err != nil {
        _ = f.Close()
        return nil, fmt.Errorf("inspect existing audit delimiter: %w", err)
    }
    return &Guard{
        eval:     engine.NewEvaluator(),
        policies: policies,
        auditFile: f,
        lastHash: report.Tail,
        auditNeedsSeparator: needsSeparator,
        engineVersion: engineVersion,
        policySetHash: policySetHash,
    }, nil
}

func (g *Guard) Check(ctx context.Context, env *domain.ActionEnvelope) (bool, *domain.EvaluationResult, error) {
    result := g.eval.Evaluate(env, g.policies, domain.PolicyModeEnforcement)
    amount, amountStatus := engine.EvaluatedAmount(env)
    timestamp := env.Timestamp
    if timestamp.IsZero() {
        timestamp = time.Now().UTC()
    }
    // Append to the audit chain. Use the CANONICAL hash
    // (ComputeCanonicalTraceHash) - it covers the decision and the
    // fields that produce it (the exact current set is canonicalTraceV3 in
    // pkg/audit/canonical.go) and is what `tg verify` recomputes. The
    // legacy ComputeTraceHash covers only six identity fields and will
    // not verify.
    trace := domain.DecisionTrace{
        CanonicalVersion:       audit.CanonicalTraceVersion,
        TraceID:                "trc-" + env.EnvelopeID,
        EnvelopeID:             env.EnvelopeID,
        Timestamp:              timestamp.UTC(),
        OrgID:                  env.OrgID,
        AgentID:                env.AgentID,
        AgentVersion:           env.AgentVersion,
        SessionID:              env.SessionID,
        TurnNumber:             env.TurnNumber,
        ToolName:               env.ToolName,
        ToolGroup:              env.ToolGroup,
        Amount:                 amount,
        AmountParseStatus:      amountStatus,
        Decision:               result.Decision,
        ActionTaken:            result.ActionTaken,
        DecisionReason:         result.DecisionReason,
        Mode:                   result.EffectiveMode,
        PoliciesMatched:        result.PoliciesMatched,
        RulesEvaluated:         result.RulesEvaluated,
        RulesTriggered:         result.RulesTriggered,
        RuleResults:            result.RuleResults,
        AppliedRuleResults:     result.AppliedRuleResults,
        PrimaryCitation:        result.PrimaryCitation,
        AppliedPrimaryCitation: result.AppliedPrimaryCitation,
        SuggestedResponse:      result.SuggestedResponse,
        IsNearMiss:             result.IsNearMiss,
        ParametersRedacted:     append([]byte(nil), env.ParametersRedacted...),
    }
	if err := audit.StampProvenance(&trace, g.engineVersion, g.policySetHash); err != nil {
		return false, result, fmt.Errorf("stamp audit provenance: %w", err)
	}

    // Serialize link -> hash -> append -> durability -> tail update. Once any
    // audit operation fails, poison this Guard instance: continuing after a
    // short write or failed fsync could fork the chain.
    g.auditMu.Lock()
    defer g.auditMu.Unlock()
    if g.auditErr != nil {
        return false, result, g.auditErr
    }
    trace.PreviousTraceHash = g.lastHash
    hash, err := audit.ComputeCanonicalTraceHash(&trace)
    if err != nil {
        g.auditErr = fmt.Errorf("hash audit trace: %w", err)
        return false, result, g.auditErr
    }
    trace.TraceHash = hash
    line, err := audit.MarshalTraceRecord(&trace)
    if err != nil {
        g.auditErr = fmt.Errorf("marshal audit trace: %w", err)
        return false, result, g.auditErr
    }
    record := make([]byte, 0, len(line)+2)
    if g.auditNeedsSeparator {
        record = append(record, '\n')
    }
    record = append(record, line...)
    record = append(record, '\n')
    n, err := g.auditFile.Write(record)
    if err == nil && n != len(record) {
        err = io.ErrShortWrite
    }
    if err != nil {
        g.auditErr = fmt.Errorf("append audit trace: %w", err)
        return false, result, g.auditErr
    }
    if err := g.auditFile.Sync(); err != nil {
        g.auditErr = fmt.Errorf("sync audit trace: %w", err)
        return false, result, g.auditErr
    }
    g.lastHash = trace.TraceHash
    g.auditNeedsSeparator = false

    // A `flag` effect is a recorded near-miss - the call still proceeds.
    return result.ActionTaken == domain.ActionAllowed ||
           result.ActionTaken == domain.ActionAllowedShadow ||
           result.ActionTaken == domain.ActionFlagged, result, nil
}
```

Then in your tool-call path:

```go
ok, result, err := guard.Check(ctx, envelope)
if err != nil {
    // Audit persistence is part of enforcement: fail closed and surface the
    // operational error instead of executing without a durable record.
    return "", fmt.Errorf("tool guard audit: %w", err)
}
if !ok {
    // Don't execute the tool. Return result.SuggestedResponse to the
    // model so it knows what to say to the user.
    return result.SuggestedResponse, nil
}
// Allowed - call the real tool.
return realTool.Execute(ctx, envelope)
```

Same engine, same audit chain, no HTTP hop. Best for high-throughput
agents where every millisecond matters.

---

## 3. Wire it into your agent framework

The integration pattern is always: **before executing a tool call,
call the policy decision point. Only execute on `allowed`.**

### 3.1 MCP (Model Context Protocol)

If your MCP server wraps other tools, intercept every `CallTool` request:

```go
// Pseudo-Go inside an MCP CallTool handler.
func (s *Server) CallTool(ctx context.Context, req CallToolRequest) (CallToolResult, error) {
    env := &domain.ActionEnvelope{
        AgentID:    s.agentID,
        SessionID:  req.SessionID,
        OrgID:      s.orgID,
        ToolName:   req.Name,
        ToolGroup:  s.toolGroups[req.Name],
        Parameters: req.Arguments,
        Timestamp:  time.Now().UTC(),
        EnvelopeID: uuid.NewString(),
    }
    ok, result, err := guard.Check(ctx, env)
    if err != nil {
        return CallToolResult{
            IsError: true,
            Content: []TextContent{{Type: "text", Text: "policy check failed: " + err.Error()}},
        }, nil
    }
    if !ok {
        return CallToolResult{
            IsError: true,
            Content: []TextContent{{Type: "text", Text: result.SuggestedResponse}},
        }, nil
    }
    return s.upstreamTools[req.Name].Call(ctx, req)
}
```

### 3.2 LangChain (Python)

Install the SDK (PyPI distribution `tool-guard-core`; Python import
`toolguard`):

```bash
pip install "tool-guard-core[langchain]"
```

Use the drop-in `ToolGuardCallbackHandler` — no boilerplate required:

```python
from toolguard import ToolGuard
from toolguard.adapters.langchain import ToolGuardCallbackHandler

guard = ToolGuard(
    mode="proxy",
    proxy_url="http://localhost:9090",
    agent_id="lc-agent",
    org_id="acme",
)
handler = ToolGuardCallbackHandler(guard, tool_groups={"issue_refund": "monetary_outflow"})

# Add the handler to any chain or agent executor.
chain = my_chain.with_config({"callbacks": [handler]})
```

The handler intercepts `on_tool_start` and raises `ToolDenied` /
`ToolEscalated` on a block, which stops the chain.  Allowed and flagged
calls proceed normally.  See `sdk/python/README.md` for full examples.

### 3.3 Microsoft AutoGen

Install the SDK:

```bash
pip install "tool-guard-core[autogen]"
```

Use the `guarded` decorator:

```python
from toolguard import ToolGuard
from toolguard.adapters.autogen import guarded

guard = ToolGuard(
    mode="proxy",
    proxy_url="http://localhost:9090",
    agent_id="autogen-agent",
    org_id="acme",
)

@guarded(guard, tool_name="issue_refund", tool_group="monetary_outflow")
def issue_refund(order_id: str, amount: float) -> dict:
    ...  # real implementation

# Register with AutoGen as normal:
assistant.register_for_execution(name="issue_refund")(issue_refund)
```

On a deny or escalate, the wrapper returns `{"error": "denied", "reason": "...",
"suggested_response": "..."}` so AutoGen's conversation loop can surface the
refusal to the LLM.

### 3.4 Anthropic / OpenAI native tool use

Install the SDK:

```bash
pip install "tool-guard-core[anthropic]"   # or [openai]
```

```python
from toolguard import ToolGuard
from toolguard.adapters.native import guard_tool_calls

guard = ToolGuard(
    mode="proxy",
    proxy_url="http://localhost:9090",
    agent_id="my-agent",
    org_id="acme",
)

# response.content is the list of tool_use blocks from the model.
allowed, denied = guard_tool_calls(
    response.content,
    guard,
    provider="anthropic",   # or "openai"
    tool_groups={"issue_refund": "monetary_outflow"},
)

# Execute only the allowed calls, then return results + error stubs to the model.
tool_results = []
for item in allowed:
    call = item["call"]
    output = TOOLS[call["name"]](**call["input"])
    tool_results.append({"type": "tool_result", "tool_use_id": call["id"], "content": output})

for item in denied:
    tool_results.append(item["tool_result"])  # pre-built is_error=True result
```

See `sdk/python/README.md` for the full OpenAI shape example.

---

## 4. Audit storage choices

`tg-proxy` writes JSONL to disk by default. Treat that file as
append-only and back it up like any other ledger. Common patterns:

- **Local file + nightly upload to object storage.** Simplest. Rotate
  daily; the rotated file is a self-contained chain you hand to your
  auditor.
- **Sidecar log shipper (fluent-bit / vector).** Tail
  `decisions.jsonl` to your existing logging pipeline. Verify chains
  on the receiving end with `tg verify`.
- **Database (Postgres / DynamoDB / etc.).** Skip the proxy's file
  output; embed the library directly (Section 2) and write each trace
  to your DB in `Guard.Check`. The hash-chain link still holds because
  it's just a string field on each row.

Whichever you pick, the rule is: do not let `tg verify` fail. If
hand-edited rows break the chain, your evidence pack stops being
tamper-evident.

---

## 5. Operational notes

- **Mode policy.** Each policy's YAML mode owns its contribution. A
  `mode: shadow` policy remains telemetry even under a call-site
  `enforcement` default, while a `mode: enforcement` policy cannot be
  downgraded by a call-site `shadow` flag. The engine resolves enforcement and
  shadow effects separately, so a higher-severity shadow effect cannot cancel
  a lower-severity enforcement gate, and an allow-only enforcement policy does
  not promote an unrelated shadow deny.
- **Latency.** Deterministic evaluation is in-process and p99 ≈ 14µs
  on commodity hardware (see `tg benchmark`). The proxy adds one
  HTTP hop plus JSON marshal/unmarshal; expect sub-millisecond round
  trips over loopback TCP on the same host and 1–3 ms across a
  Kubernetes pod.
  Measurement conditions and the same-runner regression gate
  are documented in [performance.md](performance.md).
- **Failure mode.** Run with `-fail-closed=true` (the default). On
  policy load failure the proxy refuses new requests; an upstream
  Envoy / NGINX can then route to a "blocked by policy" handler.
- **Hot reload.** `SIGHUP` (or `POST /reload`) re-reads `-policy-dir`
  atomically. In-flight requests finish under the old policies; the
  next request sees the new ones.
- **Concurrency.** All endpoints are safe under concurrent load. The
  audit-log writer is serialised by a mutex so hash-chain links cannot
  interleave; expect ~tens of thousands of evaluations per second per
  CPU before that serialisation becomes the bottleneck.

---

## 6. Verification

After every deploy:

```bash
# Was the policy directory loaded?
curl -sf http://localhost:9090/readyz

# Are decisions being recorded?
tail -f /var/lib/tg-proxy/decisions.jsonl

# Is the chain intact?
./bin/tg verify -file /var/lib/tg-proxy/decisions.jsonl

# Score a known-bad envelope to confirm the proxy denies it.
# (examples/call_over_cap.json ships in the repo: a $1000 refund
#  against the $500 cap policy.)
curl -X POST http://localhost:9090/evaluate \
  -H "Content-Type: application/json" \
  -d @examples/call_over_cap.json | jq .decision
# expected: "denied"
```

---

## 7. Decision receipts

After an audit append returns successfully, `tg-proxy` adds an optional
`decision_receipt` to the `/evaluate` response. This includes ordinary 200
responses, a 202 escalation response, and a pre-engine boundary deny when its
deny trace was appended. The pure engine result and the non-durable
`tg evaluate` CLI output do not contain receipts.

An approved or denied escalation carries a separate `resolution_receipt` for
the terminal audit record. The pending escalation has no resolution receipt;
after a successful resolution append, the receipt is returned by the mutating
endpoint and retained on later `GET /escalations/{id}` responses.

```json
{
  "receipt_version": "1",
  "trace_id": "trc-1770000000000000000",
  "trace_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "hash_algorithm": "sha256",
  "canonical_trace_version": "v3",
  "integrity_model": "hash-chain",
  "decision": "denied",
  "action_taken": "denied",
  "timestamp": "2026-08-25T00:00:00Z",
  "issuer": "proxy-instance-7",
  "receipt_uri": "urn:tool-guard:trace:v3:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

`issuer` is omitted when the underlying trace has no `signed_by` instance
identity. Its presence does not turn the receipt into a signature.
`receipt_uri` is an opaque, non-resolvable URN keyed by the trace hash:

```text
urn:tool-guard:trace:<canonical-version>:<trace-hash>
```

There is deliberately no HTTP resolver. Correlate the URI or `trace_hash`
with the retained audit record and run `tg verify` over the complete chain.
External consumers should compare the record's `trace_id`, `trace_hash`,
`decision`, `action_taken`, and `timestamp` before storing the correlation.

### Safety boundaries (verbatim)

- This is a **tamper-evident hash-chain reference, not a signed or independently authentic receipt**.
- Absence of a receipt is never authorization.
- Receipt creation failure never weakens or delays the underlying decision.
- Durability follows `audit-sync-mode`; the receipt proves an append was accepted, not that it is fsync-durable beyond that mode's guarantee.
- No canonical-trace change, no schema version bump.

In shadow mode, `decision` is what the policy would have decided while
`action_taken` is what the proxy actually enforced (`allowed_shadow`). Durable
downstream consumers must key execution state on `action_taken`.

The Python SDK exposes `DecisionReceipt` and `Escalation` types. Its neutral,
dependency-free memory adapter attaches only the opaque URI to a dict-shaped
record:

```python
from toolguard.adapters.memory import with_receipt_reference

result = guard.evaluate_raw("issue_refund", {"amount": 100})
event = with_receipt_reference(
    {"tool": "issue_refund", "outcome": result.action_taken},
    result,
)
# event has tool_guard_receipt_uri only when the proxy supplied a receipt.
```

This helper writes no external data and defines no inbound policy field. Store
delivery, retention, disclosure, authentication, and any future resolver are
separate product/security decisions.

---

## Minimal Dockerfile

```dockerfile
# syntax=docker/dockerfile:1.6
FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/tg-proxy ./cmd/tg-proxy
RUN CGO_ENABLED=0 go build -trimpath -o /out/tg ./cmd/tg

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/tg-proxy /usr/local/bin/tg-proxy
COPY --from=build /out/tg /usr/local/bin/tg
USER nonroot:nonroot
EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/tg-proxy"]
CMD ["-listen=:9090"]
```

Build with `docker build -t tg-proxy:dev .` and run with `docker run -p 9090:9090 -v $PWD/policies:/policies tg-proxy:dev -policy-dir=/policies`.
