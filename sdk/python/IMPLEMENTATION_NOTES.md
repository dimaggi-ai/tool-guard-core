# SDK Implementation Notes

## What was built

Full Python SDK (`toolguard`, initially built as unpublished v0.1.0; PyPI
distribution `tool-guard-core` begins with the lockstep v0.8.0 release) for
Tool Guard Core, shipped at `sdk/python/`. It turns the doc-pattern-only
LangChain/AutoGen/native
snippets in `docs/integration.md` into shipped, tested, importable code.

## Tests

`make sdk-test` builds the programs, installs the client with its `dev`
extra and runs the tests in `sdk/python/tests`. The run fails below 90%
coverage. `test_contract.py` checks the client against the built `tg`.
`.github/workflows/ci.yml` runs the same target with Python 3.10 and 3.12.

## JSON field names mirrored (for spot-check)

These fields use the names in the [HTTP API](../../api/openapi.yaml).

**ActionEnvelope**:
`envelope_id`, `timestamp`, `agent_id`, `session_id`, `org_id`,
`agent_version`, `framework`, `turn_number`, `department`,
`tool_name`, `tool_server`, `tool_group`, `parameters`,
`parameters_redacted`, `context`, `integration_type`,
`proxy_version`, `tls_verified`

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

**EvaluationResult**
`decision`, `action_taken`, `decision_reason`, `effective_mode`,
`policies_matched`, `rules_evaluated`, `rules_triggered`,
`rule_results`, `primary_citation`, `is_near_miss`, `suggested_response`

**Decision** wire values: `"allowed"`, `"denied"`, `"escalated"`, `"flagged"`
**ActionTaken** wire values: `"allowed"`, `"denied"`, `"escalated"`, `"flagged"`, `"allowed_shadow"`

**RuleResult**: `rule_id`, `rule_name`, `policy_id`, `policy_version`,
`matched`, `effect`, `severity`, `citation`, `details`

**Citation**: `document_id`, `document_title`, `section`, `page`, `line`, `excerpt`

## CLI backend details

`tg evaluate` reads one policy set (`-policy FILE` or `-policy-dir DIR`) and
one envelope JSON (`-call`) per invocation. The SDK writes the envelope to a
temp file and passes its configured policy file or directory to `tg evaluate`
in one call. Evaluating the complete set together preserves mixed
shadow/enforcement behavior exactly.

See the [CLI exit codes](../../docs/cli-reference.md#exit-codes).
- `0`: allowed / allowed_shadow
- `3`: denied
- `4`: escalated
- `1`: internal error (raises `RuntimeError`)
- `2`: usage error (raises `RuntimeError`)

## Framework / integration_type stamps

| Adapter | framework | integration_type |
|---|---|---|
| Direct `ToolGuard()` | `"sdk"` | `"sdk"` |
| LangChain | `"langgraph"` | `"langgraph_middleware"` |
| AutoGen | `"sdk"` | `"sdk"` |
| Native OpenAI/Anthropic | `"sdk"` | `"sdk"` |
| MCP | `"mcp"` | `"mcp_proxy"` |

The engine passes these values on unchanged.

## Known gaps

- LangGraph's asynchronous tool calls (`on_tool_start_async`) have no
  adapter yet.
- The AutoGen adapter passes positional arguments under the key `_args`.
  A rule on a named parameter does not see them.
