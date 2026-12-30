"""Start the built proxy with the repository's default policies."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from http.client import HTTPConnection


ROOT = Path(__file__).resolve().parents[3]
HOME = "USERPROFILE" if os.name == "nt" else "HOME"


def check(proxy, folder):
    audit_log = folder / "audit.jsonl"
    args = [proxy, "-listen", "127.0.0.1:0", "-audit-log", audit_log]
    env = dict(os.environ, HOME="", USERPROFILE="")
    missing = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, timeout=10)
    assert missing.returncode == 1 and b"no home is set" in missing.stderr, missing
    assert not audit_log.exists(), "audit log should not be created when policy load fails"

    env[HOME] = str(folder)
    log = folder / "stderr"
    with log.open("wb") as output, subprocess.Popen(args, cwd=ROOT, env=env, stderr=output) as proc:
        try:
            deadline = time.monotonic() + 10
            while True:
                data = log.read_bytes()
                match = re.search(rb"listening on 127\.0\.0\.1:(\d+) ", data)
                if match:
                    break
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(log.read_text(errors="replace"))
                time.sleep(0.02)
            conn = HTTPConnection("127.0.0.1", int(match[1]), timeout=5)
            try:
                conn.request("GET", "/readyz")
                response = conn.getresponse()
                body = json.load(response)
                assert response.status == 200 and body["status"] == "ready", body
                count = sum(p.suffix in (".yaml", ".yml") for p in (ROOT / "policies").iterdir() if p.is_file())
                assert body["policies"] == count > 0, body

                targets = [folder / ".ssh/id_ed25519"]
                if sys.platform == "darwin":
                    targets.append(folder / ".SSH/id_ed25519")
                for target in targets:
                    payload = json.dumps({
                        "tool_name": "Read",
                        "tool_group": "filesystem",
                        "parameters": {"file_path": str(target)},
                    }).encode()
                    conn.request("POST", "/evaluate", body=payload, headers={"Content-Type": "application/json"})
                    r = conn.getresponse()
                    res = json.load(r)
                    assert r.status == 200 and res["decision"] == "denied", (target, res)

                payload = json.dumps({
                    "tool_name": "bash",
                    "tool_group": "shell",
                    "cwd": str(folder),
                    "parameters": {"command": "cat ~/.ssh/id_ed25519"},
                }).encode()
                conn.request("POST", "/evaluate", body=payload, headers={"Content-Type": "application/json"})
                r = conn.getresponse()
                res = json.load(r)
                assert r.status == 200 and res["decision"] == "denied", res
                print(f"Proxy ready with {count} shipped policies")
            finally:
                conn.close()
        finally:
            proc.kill()
            proc.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="tg proxy ") as tmp:
        check(Path(sys.argv[1]).resolve(), Path(tmp).resolve())
