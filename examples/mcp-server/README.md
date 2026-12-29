# MCP bridge

The Python bridge reads JSON-RPC on standard input and writes replies to
standard output. It exposes `issue_refund` and `export_customer_data`.
It checks calls with `tg-proxy` before returning a simulated tool result.
It never issues a real refund or exports real customer records.

Set `-tg-proxy` to the proxy base URL. The default is
`http://127.0.0.1:9090`. Set `-agent-id` and `-org-id` for the caller.
The default `-framing auto` detects the input format.

Run the bridge test from the repository root. It uses a local HTTP fixture.

```sh
python3 -m unittest discover -s examples/mcp-server
```

```text
Ran 1 test in 2.010s

OK
```
