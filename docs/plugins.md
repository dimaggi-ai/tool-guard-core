# Plug-ins

Use a plug-in when a check needs code, such as reading a file format.
Use a list or pattern for a text match. A plug-in is trusted code.
It runs with the user's permissions. Review the program and its dependencies.

## Example

Save this as `review.py` in the installation folder on Linux. It checks
the first word of a command against a list in the policy.

```python
#!/usr/bin/python3
import json
import sys

request = json.load(sys.stdin)
if request["tool_guard_plugin"] != 1 or request["check"] != "review":
    sys.exit(1)

command = request["fields"]["parameters.command"]
words = command.split()
if not words:
    sys.exit(1)

hit = words[0] in request["settings"]["programs"]
answer = {"match": hit}
if hit:
    answer["detail"] = "Review this program."
print(json.dumps(answer))
```

```sh
chmod +x review.py
```

Add this entry to `install.yaml`. The owner chooses the executable.
A policy can only refer to it by name. Register each custom program
explicitly, even if it sits beside the CLI. An unregistered name stops
compilation. See [direct registrations](cli-reference.md#policies-and-calls).

```yaml
plugins:
  review:
    program: review.py
    env: []
    time_ms: 1000
    max_output: 4096
```

Use the following condition in a version 2 rule with `effect: escalate`.

```yaml
conditions:
  plugin:
    name: review
    fields: [parameters.command]
    settings: {programs: [git]}
```

Run `tg apply` after reviewing each change. It records the program's
SHA-256 checksum. For a direct call with the [sample request](../README.md#check-calls-in-your-program)
and the modified policy in `review.yaml`, run

```sh
tg evaluate -plugin review=./review.py -policy review.yaml -call call.json
```

The result includes `"action_taken":"escalated"`. Use a direct call to
exercise the program. Policy tests treat the entire rule containing a plug-in
as a match when in scope. They do not start the program.

## Protocol

The host starts the program directly in the caller's working directory.
It writes one JSON object to standard input with the check name, settings,
protocol version (`tool_guard_plugin` is `1`) and the selected fields.

For fields under `parameters` and `context.agent_supplied`, the host
omits missing fields and preserves explicit `null` values. A single match
keeps its JSON type, so the number `1` and the string `"1"` are distinct.
If a field matches several values, the host sends them in an array.
Each value keeps its type.

The host can supply defaults or convert values for built-in fields.
For example, a missing `department` becomes `""`. If a call contains
`"parameters":{"amount":"5"}`, selecting `parameters.amount` gives the
string `"5"`, while selecting `amount` gives the number `5`.

```json
{"tool_guard_plugin":1,"check":"review","settings":{"programs":["git"]},"fields":{"parameters.command":"git push origin main"}}
```

Write `{"match":true,"detail":"Review this program."}` or `{"match":false}`
to standard output and exit 0. The host reuses an identical check within
one call. A changed executable, timeout, oversized reply, invalid reply or
nonzero exit counts as a match. Choose the rule effect accordingly.
You cannot negate this check.

`time_ms` limits elapsed milliseconds. `max_output` limits bytes.
An installation entry defaults to 8000 ms and 65536 bytes.
A direct `-plugin` registration defaults to 30000 ms and 65536 bytes.
A positive `llm_classify.timeout_seconds` sets the program deadline for that check.
The hook's own deadline still applies.
List environment names in `env`. The compiler adds `PATH`, `HOME`,
`TMPDIR` and `SystemRoot`. The combined limit is 32 names.

The bundled `llm-classify` next to the running program needs no registration.
It also receives `TYPESAFE_API_KEY`, `TYPESAFE_BASE_URL`, `HTTP_PROXY`,
`HTTPS_PROXY`, `NO_PROXY` (and the lowercase forms of the three proxy names),
`SSL_CERT_FILE` and `SSL_CERT_DIR` when set. System One
and Ollama follow the proxy environment except for loopback hosts; image
fetches never use a proxy and Ollama never follows redirects. An explicit
entry replaces these defaults.

On Linux, HTTPS connections trust the certificate authorities of the system.
`SSL_CERT_FILE` replaces the system's file and `SSL_CERT_DIR` replaces its
folders. macOS and Windows use the list built into the program. If your
servers use a private authority there, set `SSL_CERT_FILE` to a PEM file with
every authority that you need. A server certificate that is itself marked as
an authority is refused.

For an explicit `plugin` entry, list the input fields under `fields`.
In `settings`, set `prompt_field` if the prompt is elsewhere than
`parameters.prompt`. Set `image_url_field` to include an image URL.
It defaults to none. The older `llm_classify` form supplies both names.

On a program failure, `details` starts with `plug-in failed: ` and gives
the reason, such as an unreadable or changed program, timeout, error exit
or invalid reply.
