# Business operations

The [policies](policies) check customer data exports, mass messages and
support credits. From the repository root, after the [build](../../README.md#build-from-source),
run the suite with Bash, curl and jq.

```sh
bash examples/run-deterministic-suite.sh business-ops
```

```text
26 passed, 0 failed
```

The script starts a local proxy on port 19090, evaluates requests and
verifies the resulting log. It does not send messages or issue credit.
