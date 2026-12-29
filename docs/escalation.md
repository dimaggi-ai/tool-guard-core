# Handle an approval

When the proxy returns 202, retain the exact call, `escalation_id` and
`poll_url`. Keep execution paused. A reviewer can list requests with
`GET /escalations` and inspect one with `GET /escalations/{id}`.

Configure an approver token file before starting the proxy.
Without a configured token, resolution requests fail. An authorized
reviewer sends `POST /escalations/{id}/approve` or
`POST /escalations/{id}/deny` with a bearer token and a JSON body
containing `approver` and `reason`. Keep that token away from the agent.

Poll the returned URL. Only an explicit approved state authorizes the
original action. A pending request can expire. Denied, expired, missing
or indeterminate records give no permission. The queue does not survive
a restart. The proxy never executes the tool.
