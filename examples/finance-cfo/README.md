# Finance approvals

The [policies](policies) check purchases, wire transfers and expense totals.
Build the programs first. From the repository root run

```sh
bash examples/run-deterministic-suite.sh finance-cfo
```

```text
18 passed, 0 failed
```

The test sends synthetic calls to a local proxy and verifies its audit chain.
No payment provider is involved. Supply trusted totals for the velocity checks
when adapting the policies.
