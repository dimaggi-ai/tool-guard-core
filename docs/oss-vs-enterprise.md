# Core and Enterprise

Core is Apache 2.0 software with no usage limit or feature gate.
Both editions are self-hosted and use the same decision engine.
New engine features belong in Core.

| Capability | Core | Enterprise |
| --- | --- | --- |
| Execution | Hooks or your tool runner apply the answer | An MCP gateway forwards allowed calls and blocks denials |
| Rules | YAML, CLI checks, shadow mode, SQL files, path, shell, write, HTTP and model checks | Same engine plus draft, review and approval workflows |
| Interfaces | C library, CLI, Python client, HTTP proxy and OpenAPI description | Gateway and management API |
| Audit | Chained JSON Lines and offline verification | PostgreSQL traces, dashboard search and signed Evidence Packs |
| Review | Shared approver token | Dashboard queue and role-based access |
| Identity and privacy | Caller supplies identity and controls sensitive data | JWT authentication, per-agent API keys, role-based access and schema-driven redaction |
| Decisions | Decision receipts | HMAC-signed decisions and replay protection with nonces |
| Usage | Rate limits and in-memory monetary windows. Caller supplies other aggregates. | Rate limits, stateful agent budgets and velocity |

Neither edition offers managed hosting, a Node SDK, gRPC, model ensemble
voting or voice matching. There is no 24/7 service commitment.
For commercial terms and support see [Enterprise](https://dimaggi.ai/products)
or contact sales@dimaggi.ai.
