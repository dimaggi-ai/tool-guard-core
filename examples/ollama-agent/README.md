# Model-driven refund demo

This example replaces the [scripted agent](../sample-app/README.md) with
a Python loop that asks a local model to propose a refund. Each proposed
call goes to the proxy. A denied or escalated call stays out of the
mock refund service.

The [launcher](run.sh) expects a running Ollama service at
`http://localhost:11434` and model `gemma4:e4b`. It checks both before
starting the demo. Set `OLLAMA_URL` and `MODEL` to select a different
local installation. Use only synthetic data in `USER_MSG`.

The launcher builds the programs, starts the mock service and proxy on
loopback ports 18080 and 19090, and replaces this example's log.
The model can change its answer between runs. Check `decisions.jsonl`
to see what it actually requested.
