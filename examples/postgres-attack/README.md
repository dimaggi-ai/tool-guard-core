# PostgreSQL and file operations

The [database policy](policies/db-protect.yaml) checks database tools
and query text. The [OS policy](policies/os-protect.yaml) checks paths
and argument vectors. Review both before adapting their allowed lists.

After building, run the policy tests from the repository root with Bash,
curl and jq. They send proposed calls to a local proxy. They do not execute
queries or shell commands.

```sh
bash examples/run-deterministic-suite.sh postgres-attack
```

```text
28 passed, 0 failed
```

The optional [Compose file](docker-compose.yml) defines a disposable
database, Python tools and a model client. Keep the demo isolated.
Use only test data and keep the sample credentials out of production.
