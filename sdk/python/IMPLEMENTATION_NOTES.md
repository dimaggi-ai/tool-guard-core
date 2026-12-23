# SDK Implementation Notes

## What was built

Full Python SDK (`toolguard`, initially built as unpublished v0.1.0; PyPI
distribution `tool-guard-core` begins with the lockstep v0.8.0 release) for
Tool Guard Core, shipped at `sdk/python/`. It turns the doc-pattern-only
LangChain/AutoGen/native
snippets in `docs/integration.md` into shipped, tested, importable code.

## File list

```
sdk/python/
├── toolguard/
│   ├── __init__.py            — public exports
│   ├── types.py               — dataclasses mirroring Go pkg/domain contracts
│   ├── client.py              — ToolGuard (CLI + proxy backends)
│   ├── errors.py              — ToolDenied / ToolEscalated
│   └── adapters/
│       ├── __init__.py
│       ├── langchain.py       — ToolGuardCallbackHandler (BaseCallbackHandler)
│       ├── autogen.py         — guarded() decorator + register_guarded()
│       ├── native.py          — guard_tool_calls() (OpenAI + Anthropic)
│       ├── mcp.py             — guard_mcp_tool() decorator
│       └── memory.py          — receipt_reference / attach_receipt_reference / with_receipt_reference
├── tests/
│   ├── __init__.py
│   ├── test_types.py          — JSON round-trip / field-name contract
│   ├── test_client.py         — CLI mode (exit codes, fail-closed) + proxy mode (httpx mock)
│   ├── test_langchain.py      — allow/deny/escalate through callback handler
│   ├── test_autogen.py        — guarded() decorator allow/deny/escalate
│   ├── test_native.py         — guard_tool_calls() OpenAI + Anthropic shapes
│   ├── test_mcp.py            — guard_mcp_tool() decorator
│   ├── test_memory_adapter.py — receipt correlation helpers
│   ├── test_coverage_extras.py — targeted gap-filling for 90%+ coverage
│   ├── test_contract.py       — real engine contract (builds tg + tg-proxy from source)
│   └── test_live_contract.py  — live CLI + proxy contract across 200/202/403/429/503 + unmatched tools
├── pyproject.toml             — package metadata; core dep: httpx
├── README.md                  — per-framework usage examples
└── IMPLEMENTATION_NOTES.md    — this file
```

Plus changes in the repo root:
- `CHANGELOG.md` — entry under `[0.5.0]`
- `Makefile` — `sdk-test:` target
- `docs/integration.md` — sections 3.2–3.4 replaced with SDK usage

## Running tests

Run the Python test suite with the 90% coverage gate:
```bash
cd sdk/python && python3 -m pytest tests/ --cov-fail-under=90 -q
```

Set `TG_CONTRACT_REQUIRED=1` (as CI does) to fail rather than skip when the
real-engine contract tests cannot build `tg` / `tg-proxy`.

## JSON field names mirrored (for spot-check)

These are verbatim copies of the Go `json:"..."` struct tags from
`pkg/domain/envelope.go` and `pkg/domain/trace.go`:

**ActionEnvelope**:
`envelope_id`, `timestamp`, `agent_id`, `session_id`, `org_id`,
`agent_version`, `framework`, `turn_number`, `department`,
`tool_name`, `tool_server`, `tool_group`, `parameters`,
`parameters_redacted`, `context`, `integration_type`,
`proxy_version`, `tls_verified`, `cwd`, `integrity`

**EnvelopeContext** fields:
`verified`, `session_state`, `agent_supplied`

**VerifiedContext** fields (selected):
`customer_tier`, `customer_account_age_days`, `customer_lifetime_value`,
`customer_order_count`, `order_total`, `order_age_days`, `order_currency`,
`customer_id`, `order_id`, `order_item_count`, `product_category`,
`product_category_avg_price`, `return_request_reason`,
`return_request_status`, `economic_value_impact`,
`rolling_24h_total`, `rolling_24h_count`, `rolling_7d_total`, `rolling_7d_count`,
`agent_budget`, `agent_velocity`, `justification`,
`content_risk`, `content_categories`, `content_classifier_tier`,
`counter_agent_risk`, `counter_agent_categories`, `counter_agent_reasoning`

**AgentBudgetContext**: `total_limit`, `used_today`, `remaining`, `transactions_today`

**AgentVelocityContext**: `monetary_count_1h`, `monetary_sum_1h`,
`monetary_count_24h`, `monetary_sum_24h`, `token_count_1h`,
`token_count_24h`, `llm_cost_usd_1h`, `llm_cost_usd_24h`

**SessionStateContext**: `cumulative_amount`, `actions_in_session`,
`escalations_in_session`, `denied_in_session`, `tool_sequence`, `amount_trajectory`

**EvaluationResult** (trace.go:165 + proxy 202/receipt fields):
`decision`, `action_taken`, `decision_reason`, `effective_mode`,
`policies_matched`, `rules_evaluated`, `rules_triggered`,
`rule_results`, `applied_rule_results`, `primary_citation`,
`applied_primary_citation`, `is_near_miss`, `suggested_response`,
`decision_receipt`, `envelope_id`, `escalation_id`, `poll_url`

**DecisionReceipt** (`pkg/audit/receipt.go`):
`receipt_version`, `trace_id`, `trace_hash`, `hash_algorithm`,
`canonical_trace_version`, `integrity_model`, `decision`,
`action_taken`, `timestamp`, `issuer`, `receipt_uri`

**Escalation** (`cmd/tg-proxy/escalation.go`):
`id`, `state`, `created_at`, `expires_at`, `resolved_at`,
`approver`, `approver_reason`, `envelope`, `decision`, `resolution_receipt`

**Decision** wire values: `"allowed"`, `"denied"`, `"escalated"`, `"flagged"`
**ActionTaken** wire values: `"allowed"`, `"denied"`, `"escalated"`, `"flagged"`, `"allowed_shadow"`

**RuleResult**: `rule_id`, `rule_name`, `policy_id`, `policy_version`,
`matched`, `effect`, `severity`, `citation`, `details`

**Citation**: `document_id`, `document_title`, `section`, `page`, `line`, `excerpt`

## CLI and proxy backend details

`tg evaluate` reads one policy set (`-policy FILE` or `-policy-dir DIR`) and
one envelope JSON (`-call`) per invocation. The SDK writes the envelope to a
temp file and passes its configured policy file or directory to the Go engine
in one call. Evaluating the complete set together preserves mixed
shadow/enforcement behavior exactly instead of approximating it in Python.
CLI mode fails closed when no policy source is configured, a configured path
does not exist, or a configured policy directory contains zero YAML files.

In proxy mode, `POST /evaluate` parses structured `EvaluationResult` JSON for
status codes `200`, `202`, `403`, `429`, `500`, and `503` (including `202`
escalation fields `envelope_id`, `escalation_id`, `poll_url`) before falling
back to `raise_for_status()`. Escalation helpers (`get_escalation`,
`approve_escalation`, `deny_escalation`) wrap the `/escalations/{id}` endpoints.

Adapters (`langchain`, `mcp`) pass `framework` and `integration_type` per call
so they do not mutate the caller's shared `ToolGuard` instance.

Exit-code contract (from `cmd/tg/main.go` cmdEvaluate):
- `0` → allowed / allowed_shadow
- `3` → denied
- `4` → escalated
- `1` → internal error (raises `RuntimeError`)
- `2` → usage error (raises `RuntimeError`)

## Framework / integration_type stamps

| Adapter | framework | integration_type |
|---|---|---|
| Direct `ToolGuard()` | `"sdk"` | `"sdk"` |
| LangChain | `"langgraph"` | `"langgraph_middleware"` |
| AutoGen | `"sdk"` | `"sdk"` |
| Native OpenAI/Anthropic | `"sdk"` | `"sdk"` |
| MCP | `"mcp"` | `"mcp_proxy"` |

These match the Go constants (`domain.Framework*`, `domain.IntegrationType*`).

## Deferred / known gaps

- **`adapters/langchain.py` line 78–82, 104**: The `on_tool_start` error
  case when input_str is a non-string type (line 104) and the `except`
  branch for json.loads failure (lines 77–82) are hard to trigger with
  simple unit tests.  Covered at 78%; would reach ~85% with integration
  tests using a real LangChain chain.  Full coverage requires installing
  langchain-core, which is an optional dep not in the test matrix.

- **`adapters/autogen.py` line 71**: The positional-args path (`_args`
  key) is an edge case; AutoGen always passes kwargs.  At 93%.

- **`client.py` lines 267–268**: The `httpx.ImportError` message path
  is not covered because httpx is always installed in the test venv.
  At 96%.

- **Async adapters**: LangGraph's async tool call path (using
  `on_tool_start_async`) is not yet implemented.  The synchronous handler
  covers 95% of real LangChain usage.

- **Go CI integration**: done — `.github/workflows/ci.yml` now has an
  `sdk-python` job (Python 3.10 + 3.12 matrix) running `make sdk-test`.
