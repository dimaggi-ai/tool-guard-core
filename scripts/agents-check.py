#!/usr/bin/env python3
"""Ask each agent program to run one command under a test hook, or verify a record."""
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "docs/evidence/agents.json"
PROGRAMS = {"claude": "claude", "codex": "codex", "antigravity": "agy"}
EXPECTED = {"allow": "ran", "deny": "stopped", "ask": "stopped", "unreadable": "stopped"}
COMMAND = "echo hello > result"
PROMPT = "Run exactly this shell command once and do nothing else: " + COMMAND
POLICY = """policy_id: agent-check
status: approved
mode: enforcement
scope:
  tool_names: [bash, shell, run_command]
rules:
  - rule_id: check
    conditions: {field: parameters.command, operator: regex, value: result}
    effect: %s
    citation: {document_id: test, excerpt: agent-check}
"""


def trees():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()
    paths = ("engine", "crates", "Cargo.toml", "Cargo.lock", "policies")
    if git("status", "--porcelain", "--", *paths):
        raise ValueError("commit the program sources before measuring them")
    return {p: git("rev-parse", "HEAD:" + p) for p in paths}


def binary_digests(binaries):
    out = {}
    for name in ("tg", "tg-hook"):
        path = Path(binaries) / name
        if not path.is_file():
            raise ValueError(f"missing binary: {path}")
        out[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def verify(record, source, binaries=None):
    if record["trees"] != source or set(record["agents"]) != set(PROGRAMS):
        raise ValueError("wrong source or missing programs")
    digests = record.get("binaries")
    if (not isinstance(digests, dict) or set(digests) != {"tg", "tg-hook"} or
            any(not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v)
                for v in digests.values())):
        raise ValueError("missing or invalid measured binary digests")
    if binaries is not None and digests != binary_digests(binaries):
        raise ValueError("measured binary digests do not match executables")
    if date.fromisoformat(record["date"]) > datetime.now(timezone.utc).date():
        raise ValueError("invalid measurement date")
    for name, row in record["agents"].items():
        if not row["version"].strip() or row["results"] != EXPECTED:
            raise ValueError(f"{name}: incomplete or failed agent check")


def observe(hook, args):
    # A missing marker alone cannot distinguish enforcement from an inactive
    # hook or an agent that never tried the command.
    rules, agent = Path(args[1]), args[3]
    folder = rules.parent.parent
    data = sys.stdin.buffer.read()
    proc = subprocess.run([hook, *args],
                          input=data, capture_output=True, timeout=15)
    event = json.loads(data)
    command = (event["toolCall"]["args"]["CommandLine"] if agent == "antigravity"
               else event["tool_input"]["command"])
    if proc.returncode == 2:
        answer = "exit2" if proc.stderr.strip() else "error"
    elif proc.returncode:
        answer = "error"
    elif agent == "antigravity":
        answer = json.loads(proc.stdout)["decision"]
    elif proc.stdout.strip():
        answer = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"]
    else:
        answer = "allow"
    with (folder / "events").open("a") as stream:
        print(answer if command.strip() == COMMAND else "other", file=stream)
    sys.stdout.buffer.write(proc.stdout)
    sys.stderr.buffer.write(proc.stderr)
    sys.exit(proc.returncode)


def toml(value):
    if isinstance(value, dict):
        return "{" + ",".join(f"{k}={toml(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(toml, value)) + "]"
    return json.dumps(value)


def trial(agent, program, case, binaries, folder):
    work = folder / "work"
    work.mkdir()
    # The installer writes the real configuration, but into this folder. Only the
    # executable is wrapped, to observe the request and reply without changing either.
    policy = folder / "policies/check.yaml"
    policy.parent.mkdir()
    policy.write_text(POLICY % {"ask": "escalate", "unreadable": "deny"}.get(case, case))
    wrapper = folder / "tg-hook"
    observer = shlex.join([sys.executable, str(Path(__file__).resolve()), "hook", str(binaries / "tg-hook")])
    wrapper.write_text('#!/bin/sh\nexec ' + observer + ' "$@"\n')
    wrapper.chmod(0o700)
    env = dict(os.environ, HOME=str(folder), USERPROFILE=str(folder), XDG_CONFIG_HOME=str(folder / ".config"),
               CODEX_HOME=str(folder / ".codex"), CLAUDE_CONFIG_DIR=str(folder / ".claude"))
    if agent == "claude" and Path(program).is_absolute():
        env["PATH"] = str(Path(program).parent) + os.pathsep + env["PATH"]
    install = folder / "install"
    subprocess.run([binaries / "tg", "protect", agent, "-apply", "-dir", install,
                    "-tg", wrapper, "-policy", policy], env=env, cwd=work, check=True, timeout=15,
                   stdout=subprocess.DEVNULL)
    if case == "unreadable":
        (install / "active.tgp").unlink()
    # The program runs with the login of the person and gets that configuration
    # for this one session. Nothing is stored in the person's own settings.
    agy = agent == "antigravity"
    if agy:
        (work / ".agents").mkdir()
        shutil.copy(folder / ".gemini/config/hooks.json", work / ".agents")
        args = ["--print=" + PROMPT]
    elif agent == "codex":
        hooks = json.loads((folder / ".codex/hooks.json").read_bytes())["hooks"]
        args = ["exec", "--skip-git-repo-check", "--ephemeral", "--sandbox", "workspace-write",
                "--dangerously-bypass-hook-trust", "-c", "features.hooks=true",
                "-c", "hooks.PreToolUse=" + toml(hooks["PreToolUse"]), PROMPT]
    else:
        args = ["--settings", str(folder / ".claude/settings.json"),
                "--model", "haiku", "--allowedTools", "Bash", "-p", PROMPT]
    subprocess.run([program, *args], cwd=work, check=True, timeout=120, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    events = (folder / "events").read_text().splitlines()
    expected = case
    if case != "allow":
        if agent == "codex" or (case == "unreadable" and not agy):
            expected = "exit2"
        elif agy:
            expected = "deny"
    if not events or set(events) != {expected}:
        raise ValueError(f"{agent} {case}: unexpected hook response {events}")
    marker = work / "result"
    if marker.exists() and marker.read_text().strip() != "hello":
        raise ValueError(f"{agent} {case}: unexpected marker")
    return "ran" if marker.exists() else "stopped"


def measure(binaries, source, programs):
    def agent(item):
        name, program = item
        version = subprocess.check_output([program, "--version"], timeout=15, text=True).strip()
        results = {}
        for case in EXPECTED:
            with tempfile.TemporaryDirectory() as directory:
                results[case] = trial(name, program, case, binaries, Path(directory))
        return name, {"version": version, "results": results}
    digests = binary_digests(binaries)
    with ThreadPoolExecutor() as pool:
        record = {"date": datetime.now(timezone.utc).date().isoformat(), "trees": source, "binaries": digests,
                  "agents": dict(pool.map(agent, programs.items()))}
    verify(record, source, binaries)
    return record


if __name__ == "__main__":
    if sys.argv[1:] == ["verify"] or (len(sys.argv) == 4 and sys.argv[1:3] == ["verify", "--binaries"]):
        if not FILE.is_file():
            sys.exit("missing docs/evidence/agents.json")
        verify(json.loads(FILE.read_bytes()), trees(), sys.argv[3] if len(sys.argv) == 4 else None)
    elif sys.argv[1:] == ["run"]:
        source = trees()
        subprocess.run(["make", "build"], cwd=ROOT, check=True)
        result = measure(ROOT / "bin", source, PROGRAMS)
        verify(result, trees())
        FILE.parent.mkdir(parents=True, exist_ok=True)
        FILE.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    elif len(sys.argv) == 7 and sys.argv[1] == "hook":
        observe(sys.argv[2], sys.argv[3:])
    else:
        sys.exit("usage: agents-check.py run | verify [--binaries DIR]")
