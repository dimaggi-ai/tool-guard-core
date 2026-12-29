"""Exercise shipped policies. Only the example warnings below are expected."""
import json
from pathlib import Path
import subprocess
import sys

tg = sys.argv[1]
expected = {
    "policies/refund_cap.yaml": ["amount-without-semantic-check", "scope-no-tool-group"],
    "examples/coding-agent-guard/policy.yaml": ["writable-scope-no-self-protection"],
    "policies/coding_agent_shell.yaml": ["writable-scope-no-self-protection"],
}
files = sorted(p for root in ("policies", "examples") for p in Path(root).rglob("*")
               if p.suffix in (".yml", ".yaml") and
               (root == "policies" or p.stem == "policy" or
                any(part in ("policies", "policies-docker") for part in p.parts)))
if not files:
    sys.exit("no policy files found")
failed = False
for path in files:
    result = subprocess.run([tg, "lint", "-policy", path], stdout=subprocess.PIPE)
    if result.returncode:
        print(f"{path}: lint failed", file=sys.stderr)
        failed = True
        continue
    findings = json.loads(result.stdout)
    actual = sorted((item["rule"], item["severity"]) for item in findings)
    if actual != [(rule, "warn") for rule in expected.get(path.as_posix(), [])]:
        print(f"{path}: unexpected lint results {actual}", file=sys.stderr)
        failed = True
print(f"Checked {len(files)} policy files", flush=True)
tests = subprocess.run([tg, "test", *files])
sys.exit(tests.returncode or int(failed))
