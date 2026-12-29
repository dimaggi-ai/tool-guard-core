# Connect a tool runner

Send the exact proposed arguments to `POST /evaluate` before execution.
The [working example](../README.md#check-calls-in-your-program) uses the
same envelope as the CLI. Assign a unique `envelope_id` and supply stable
agent, session and organization IDs. Set `tool_group` to match the policy.
Populate verified fields from trusted records.

Use `action_taken` even on HTTP 200. A policy denial can return 200.
Only `allowed`, `allowed_shadow` and `flagged` permit execution.
Keep the flag for review. `decision` records the rule outcome, which can
differ in shadow mode. Keep `decision_receipt` when present.

Hold HTTP 202 requests for [approval](escalation.md). Stop on `denied`,
HTTP errors including 403 and 429, timeouts, malformed replies or unknown
actions. Never change the arguments after approval. Check a new call instead.

For other interfaces see the [Python client](../sdk/python/README.md)
and [C example](architecture.md#embed-the-c-engine).
