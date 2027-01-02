# Python client

The distribution is `tool-guard-core`. Import `toolguard`.
For the source checkout, put `sdk/python` on `PYTHONPATH` and install
the dependencies in [pyproject.toml](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/sdk/python/pyproject.toml).

Use the [proxy example](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/README.md#check-calls-in-your-program) for
a running service. For a local CLI check, put `tg` on PATH and run this
from the repository root.

```python
from toolguard import ToolGuard

guard = ToolGuard(mode="cli", tg_bin="tg", policy_dir="examples/sample-app/policies",
                  agent_id="demo", org_id="team")
result = guard.evaluate_raw("issue_refund", {"amount": 100})
print(result.action_taken)
```

`evaluate_raw` returns the result for inspection. `evaluate` raises
`ToolDenied` or `ToolEscalated` for calls that must wait or stop.
Keep the tool idle on client errors. See the [integration guide](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/docs/integration.md)
for shadow decisions.
