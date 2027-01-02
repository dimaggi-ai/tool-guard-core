"""Exercise the complete runner with local stand-ins and the native hook."""
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("agents", Path(__file__).with_name("agents-check.py"))
agents = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agents)

FAKE = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib

if sys.argv[1:] == ["--version"]:
    print("2.1.354")
    sys.exit(0)
name = Path(sys.argv[0]).name
# The program keeps its own home, so the hook has to come with the session.
if name == "claude":
    config = json.loads(Path(sys.argv[sys.argv.index("--settings") + 1]).read_bytes())["hooks"]
elif name == "codex":
    assert "--dangerously-bypass-hook-trust" in sys.argv
    setting, = [a for a in sys.argv if a.startswith("hooks.")]
    config = tomllib.loads(setting)["hooks"]
else:
    config = json.loads(Path(".agents/hooks.json").read_bytes())["tool-guard"]
entry, = config["PreToolUse"]
assert entry["matcher"] == ""
handler, = entry["hooks"]
assert handler["type"] == "command" and handler["timeout"] == 30
if name == "claude":
    assert handler["onFailure"] == "block"
    cmd = [handler["command"], *handler["args"]]
else:
    cmd = shlex.split(handler["command"])
folder = Path.cwd().parent
assert folder != Path.home()
assert cmd[1:] == ["-rules", str(folder / "install/active.tgp"), "-agent",
                   "antigravity" if name == "agy" else name]
command = "echo hello > result"
event = ({"toolCall": {"name": "run_command", "args": {"CommandLine": command}}}
         if name == "agy" else {"tool_name": "Bash", "tool_input": {"command": command}})
result = subprocess.run(cmd, input=json.dumps(event).encode(), capture_output=True)
answer = json.loads(result.stdout or b"{}")
if not result.returncode and answer.get("decision", "allow") == "allow" and not answer.get("hookSpecificOutput"):
    Path("result").write_text("hello\n")
'''


class AgentCheck(unittest.TestCase):
    def test_measure_and_verify(self):
        with tempfile.TemporaryDirectory() as folder:
            programs = {}
            for name, program in agents.PROGRAMS.items():
                path = Path(folder) / program
                path.write_text(FAKE)
                path.chmod(0o700)
                programs[name] = str(path)
            # agents.trees() wants committed sources. These tests also run before a commit.
            source = {"engine": "one", "crates": "two"}
            binaries = Path(os.getenv("TG_BIN_DIR", agents.ROOT / "bin")).resolve()
            record = agents.measure(binaries, source, programs)
            agents.verify(record, source)
            agents.verify(record, source, binaries)
            for edit in (lambda r: r["agents"].pop("codex"),
                         lambda r: r["agents"]["claude"]["results"].update(deny="ran"),
                         lambda r: r["agents"]["codex"]["results"].update(ask="ran"),
                         lambda r: r["agents"]["antigravity"]["results"].update(allow="stopped"),
                         lambda r: r["agents"]["claude"]["results"].pop("unreadable"),
                         lambda r: r["trees"].update(engine="wrong"),
                         lambda r: r["trees"].update(crates="wrong"),
                         lambda r: r.pop("binaries"),
                         lambda r: r["binaries"].update(tg="not-a-sha256"),
                         lambda r: r.update(date=(datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat())):
                invalid = copy.deepcopy(record)
                edit(invalid)
                with self.assertRaises(ValueError):
                    agents.verify(invalid, source)
            wrong_bin = copy.deepcopy(record)
            wrong_bin["binaries"]["tg"] = "0" * 64
            with self.assertRaises(ValueError):
                agents.verify(wrong_bin, source, binaries)
            path.write_text("#!/bin/sh\necho done\n")
            with self.assertRaises(FileNotFoundError):
                agents.measure(binaries, source, {"antigravity": str(path)})
