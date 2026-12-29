# Content generation

The [policies](policies) use the bundled classifier to check prompts for
text, image and audio tools. They expect a local Ollama instance with
`gemma4:e4b` available. See [model settings](../../docs/content-gen-bundle.md)
before using real prompts.

The [mock service](tools/main.py) needs Python 3 and returns sample responses.
For a local health check, run the service from the repository root and
use a second terminal for the request.

```sh
python3 examples/content-gen/tools/main.py -listen 127.0.0.1:18091
```

```sh
curl -sf --max-time 2 http://127.0.0.1:18091/healthz
```

The reply is `ok`. This checks the mock service alone. The [policy suite](test-policies.sh)
requires the proxy and the model. [Compose](docker-compose.yml) uses
the separate [container policies](policies-docker).
