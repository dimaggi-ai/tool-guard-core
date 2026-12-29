# First decision

After the [build](../README.md#build-from-source), run these calls from
the repository root. They only evaluate requests. No refund is issued.

```sh
bin/tg evaluate -policy policies/refund_cap.yaml -call examples/call_under_cap.json
bin/tg evaluate -policy policies/refund_cap.yaml -call examples/call_over_cap.json
```

The first returns `"action_taken":"allowed"` and exits 0. The second
returns `"action_taken":"denied"` and exits 3. Read `decision_reason`
to find the rule. Next, [install a hook](protect.md) or
[connect an application](integration.md).
