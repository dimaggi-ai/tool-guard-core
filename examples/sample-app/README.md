# Refund demo

From the repository root, with the [build tools](../../README.md#build-from-source),
Python 3 and curl available, run

```sh
bash examples/sample-app/run.sh
```

The script starts a Python refund service on loopback port 18080 and a
proxy on 19090. It replaces this example's previous log. The Python agent
checks four requests. Only the first and last reach the refund service.

| Amount | Detail | Action |
| --- | --- | --- |
| 85 | Damaged item | Allowed |
| 1000 | Above the cap | Denied |
| 85 | Reason mentions 1500 | Escalated |
| 120 | Ordinary refund | Allowed |

The script verifies `decisions.jsonl` and stops both processes.
The verification output includes

```text
  "intact": true,
  "records": 4,
```
