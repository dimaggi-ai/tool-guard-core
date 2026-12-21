# `tg-mcp-gateway` — Tool Guard Native MCP Security Gateway

`tg-mcp-gateway` is the native **Model Context Protocol (MCP) Security Gateway** for **DIMAGGI Tool Guard Core** (addressing **NEON-003** and incorporating **NEON-001** non-finite numeric defense by design).

It is implemented in pure Go (`go 1.26.1`) with **zero external dependencies** (Go standard library only), enabling 100% offline builds, deterministic security enforcement, and tamper-evident audit logging for both **Streamable-HTTP** and **stdio** MCP transports.

---

## Architecture

Every MCP JSON-RPC 2.0 request passes through a strict, fail-closed 6-stage pipeline before any upstream tool is invoked:

```text
Client (Agent / Host)
   │
   ├─ GET /.well-known/oauth-protected-resource  ──► RFC 9728 Metadata JSON
   │
   └─ POST /mcp (or stdio JSON-RPC 2.0)
         │
         ▼
   [1] OAuth 2.1 + RFC 9728 Authenticator (pkg/gateway/auth.go)
         • Rejects query-string access_token (OAuth 2.1 §5.2)
         • Verifies Bearer token signature/claims, issuer, RFC 8707 audience, scopes
         • Returns 401 with `WWW-Authenticate: Bearer resource_metadata="..."`
         │
         ▼
   [2] SHA-256 Schema Pinning Registry (pkg/gateway/pinning.go)
         • Canonicalizes tool descriptors (sorted keys, deterministic JSON)
         • Pins SHA-256 on first approved registration
         • Blocks (DENY) any `tools/list` or `tools/call` where live schema mutated ("rug pull")
         │
         ▼
   [3] Deterministic Injection & Poisoning Scanner (pkg/gateway/scanner.go)
         • Zero-width, bidi-override, and Unicode tag-block smuggling detection
         • Hidden system/role delimiters (`<|system|>`, `<IMPORTANT>`, `<<SYS>>`, etc.)
         • Instruction-ignore and stealth concealment directives
         • Covert exfiltration commands/URLs (`curl`, `wget`, `/dev/tcp/`, webhook/secret params)
         │
         ▼
   [4] Fail-Closed Policy Evaluator (pkg/gateway/policy.go)
         • Default-DENY tool allowlist + per-tool OAuth scopes + argument size caps
         • NEON-001 defense: rejects `NaN` / `±Inf` floats, overflowing JSON numbers, and `"NaN"`/`"+Inf"` strings
         • Irreversibility gate: blocks irreversible tools unless explicit human approval is present
         │
         ▼
   [5] Hash-Chained JSONL Audit Logger (pkg/gateway/policy.go)
         • Serializes SHA-256 hash-chained receipts (`prev_hash` → `receipt_hash`) from genesis
         • Fails CLOSED (DENY, zero upstream dispatch) if audit persistence fails
         │
         ▼
   [6] Upstream MCP Server Dispatch (pkg/gateway/gateway.go)
```

---

## Usage

### Run Offline Test Suite (with Race Detector)

```bash
GOTOOLCHAIN=local GOPROXY=off go test -race -v -count=1 ./...
```

### Build & Run Streamable-HTTP Gateway

```bash
GOTOOLCHAIN=local GOPROXY=off go build -o tg-mcp-gateway ./cmd/tg-mcp-gateway

TG_JWT_SECRET="replace-with-kms-secret" \
./tg-mcp-gateway \
  -mode=http \
  -addr=127.0.0.1:8080 \
  -resource=https://mcp.dimaggi.local \
  -auth-server=https://auth.dimaggi.local \
  -scopes=mcp:tools \
  -audit-log=./audit.jsonl
```

### Run Stdio Gateway

```bash
./tg-mcp-gateway -mode=stdio -audit-log=./audit.jsonl -stdio-subject=local-operator
```

---

## Comparison: `tg-mcp-gateway` vs. Microsoft AGT & MCP Spec `2026-07-28`

| Capability | MCP Spec `2026-07-28` Baseline | Microsoft Agent Governance Toolkit (AGT) | DIMAGGI `tg-mcp-gateway` |
| --- | --- | --- | --- |
| **OAuth 2.1 + RFC 9728 Metadata** | Required (`/.well-known/oauth-protected-resource`, `WWW-Authenticate` `resource_metadata`, RFC 8707 audience binding) | Supported via Entra/SDK middleware | **Native stdlib implementation** (`auth.go`): RFC 9728 handler, `WWW-Authenticate` 401/403 challenges, audience/issuer/scope binding, query-token rejection |
| **MCP Rug-Pull Defense (`tools/list` / `tools/call`)** | Advisory warning; no mandatory pinning mechanism | Optional policy checks; typically relies on external catalog | **Built-in canonical SHA-256 schema pinning** (`pinning.go`): verifies live upstream schema before every `tools/list` and `tools/call`, blocking mid-session drift |
| **Tool Poisoning & Prompt Injection Scanning** | Out of scope of core transport spec | Often relies on cloud LLM/Prompt Shields (adds latency & external network dependency) | **100% deterministic, offline scanner** (`scanner.go`): catches system overrides, instruction-ignore, covert exfil, and zero-width/bidi/tag Unicode smuggling in microseconds |
| **Non-Finite Numeric Hardening (NEON-001)** | JSON spec omits `NaN`/`Inf`; string/overflow bypasses left to servers | Not enforced at gateway parameter boundary | **Fail-closed recursive validator** (`policy.go`): rejects `NaN`/`±Inf` floats, overflowing `json.Number`, and `"NaN"`/`"+Inf"`/`"-Infinity"` strings |
| **Irreversibility Gate** | Tool annotations are advisory hints only | Configurable approval workflows | **Enforced fail-closed policy gate** (`policy.go`): irreversible tools are denied unless explicit human approval is supplied |
| **Tamper-Evident Audit Receipts** | Not specified | Telemetry/OpenTelemetry export (typically best-effort, fail-open) | **SHA-256 hash-chained JSONL receipts** (`policy.go`) committed **before** upstream dispatch; **fails closed** on any write/sync error, with offline `VerifyAuditChain` verifier |
| **Supply-Chain Footprint** | N/A | Multi-package SDK dependency tree | **Zero external dependencies** (pure Go stdlib, `GOPROXY=off` verified) |
