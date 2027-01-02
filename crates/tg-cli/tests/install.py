"""Exercise built programs only. Usage: install.py TG TG-HOOK [TG-081] [--crashes]."""
import hashlib
import json
import os
from pathlib import Path
import random
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
WIN = os.name == "nt"
EXE = ".exe" if WIN else ""
COUNT = 0


def snapshot(folder):
    return {p: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in folder.rglob("*") if p.is_file()}


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def bash(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def shown(path):
    # The program follows links and keeps short Windows names such as RUNNER~1.
    return path if WIN else path.resolve()


class Profile:
    def __init__(self, folder, label):
        self.home = folder / label
        self.home.mkdir()
        self.config = self.home / ".claude/settings.json"
        self.config.parent.mkdir()
        self.state = Path(str(self.config) + ".tool-guard-state.json")
        self.codex = self.home / ".codex"
        self.gemini = self.home / ".gemini/config/hooks.json"
        self.dir = self.home / ("Library/Application Support" if sys.platform == "darwin" else "cfg") / "tool-guard"
        self.yaml = self.dir / "install.yaml"
        self.rules = self.dir / "active.tgp"
        self.manifest = self.dir / "active.json"
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                        XDG_CONFIG_HOME=str(self.home / "cfg"), APPDATA=str(self.home / "cfg"),
                        CODEX_HOME=str(self.codex), PATH=str(TG.parent))

    def run(self, *args, code=0, program=None, payload=None):
        global COUNT
        COUNT += 1
        raw = None if payload is None else json.dumps(payload).encode()
        result = subprocess.run([program or TG, *args], env=self.env, cwd=self.home,
                                input=raw, capture_output=True, timeout=8)
        assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
        return result

    def status(self, name="claude", code=0):
        return json.loads(self.run("status", name, code=code).stdout)

    def handler(self):
        return read(self.config)["hooks"]["PreToolUse"][-1]["hooks"][0]

    def call(self, payload):
        h = self.handler()
        argv = [h["command"], *h["args"]] if "args" in h else shlex.split(h["command"])
        response = self.run(*argv[1:], program=argv[0], payload=payload).stdout
        return json.loads(response)["hookSpecificOutput"]["permissionDecision"] if response else "pass"

    def preview(self, *args):
        before = snapshot(self.home)
        result = self.run(*args)
        assert before == snapshot(self.home), args
        return json.loads(result.stdout)


def install(folder):
    p = Profile(folder, "profile 'with spaces'")
    p.run("protect", code=2)
    p.run("protect", "other", code=2)
    p.run("apply", "-bad", code=2)
    assert not p.status(code=3)["protected"]
    original = b'{ "extra": [null, 42], "hooks": {"PreToolUse": [{"other":1,"hooks":[{"command":"keep"}]}]} }\n'
    target = p.home / "target.json" if not WIN else p.config
    target.write_bytes(original)
    if not WIN:
        target.chmod(0o640)
        p.config.symlink_to(target)
    args = ["protect", "claude"]
    assert p.preview(*args)["changed"]
    p.run(*args, "-apply")
    assert p.status()["protected"] and not p.status()["needs_apply"]
    if not WIN:
        assert p.config.is_symlink() and stat.S_IMODE(target.stat().st_mode) == 0o640
        assert p.handler()["onFailure"] == "block"
    assert p.handler()["timeout"] == 30
    assert read(p.config)["extra"] == [None, 42]
    assert read(p.config)["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "keep"
    before = snapshot(p.home)
    assert not p.preview(*args)["changed"]
    p.run(*args, "-apply")
    assert snapshot(p.home) == before
    assert p.call(bash("echo ok")) == "pass"
    if WIN:
        assert p.call(bash("echo x > nul")) == "pass"
    assert p.call(bash("rm -rf /")) == "deny"
    for command in (
        "time rm -rf ~",
        "FOO=1 rm -rf ~",
        "if true; then rm -rf ~; fi",
        "timeout 5 rm -rf /",
    ):
        assert p.call(bash(command)) == "deny", command
    assert p.call(bash("echo 'rm -rf /'")) == "pass"
    assert p.call(bash("rm -rf ~/project/node_modules")) == "ask"
    assert p.call(bash("rm -rf /home/me/project/build")) == "ask"
    assert p.call(bash("rm /home/me/my-report.txt")) == "pass"
    assert p.call(bash("git push")) == "ask"
    for key, value in read(p.manifest)["sources"].items():
        assert hashlib.sha256(Path(key).read_bytes()).hexdigest() == value
    policy = Path(p.status()["policy_path"])
    good = policy.read_bytes()
    policy.write_text("invalid")
    status = p.status()
    assert status["protected"] and status["needs_apply"] and "tg apply" in status["message"]
    before = p.rules.read_bytes()
    p.run("apply", code=1)
    assert p.rules.read_bytes() == before and p.call(bash("rm -rf /")) == "deny"
    policy.write_bytes(good.replace(b"effect: deny", b"effect: flag").replace(b"expect: deny", b"expect: ask"))
    assert b"weaker" in p.run("apply", "-dry-run").stdout
    policy.write_bytes(good)
    settings = p.yaml.read_text(encoding="utf-8")
    for bad in ["unknown: yes", "time_ms: 2", "log_required: 1", 'policies: [42]',
                'agents: {claude: {agent_id: x, bad: true}}', "mode: false"]:
        key = bad.split(":")[0]
        p.yaml.write_text("\n".join(s for s in settings.splitlines() if not s.startswith(key + ":")) + "\n" + bad)
        error = p.run("apply", code=1).stderr
        assert f"{shown(p.yaml)}:{len(p.yaml.read_text().splitlines())}:".encode() in error, (bad, error)
        assert p.rules.read_bytes() == before
    p.yaml.write_text(settings.replace("mode: enforce", "mode: watch"), encoding="utf-8")
    assert p.status()["needs_apply"]
    snap = snapshot(p.home)
    assert b"watch" in p.run("apply", "-dry-run").stdout
    assert snapshot(p.home) == snap
    p.run("apply")
    assert p.status(code=3)["mode"] == "watch" and p.call(bash("rm -rf /")) == "pass"
    watch = p.rules.read_bytes()
    p.run("apply")
    p.run("rollback")
    assert p.rules.read_bytes() == before and p.status()["needs_apply"]
    assert p.call(bash("rm -rf /")) == "deny"
    p.run("rollback")
    assert p.rules.read_bytes() == watch and not p.status(code=3)["needs_apply"]
    p.rules.write_bytes(b"broken")
    assert not p.status(code=3)["rules_ok"]
    p.run("apply")
    assert p.rules.read_bytes() == watch
    manifest = p.rules.with_name("active.json")
    for command, rules in [("rollback", before), ("apply", watch), ("apply", watch), ("rollback", before)]:
        manifest.write_text("{")
        assert not p.status(code=3)["rules_ok"]
        p.run(command)
        assert p.rules.read_bytes() == rules and p.status(code=0 if rules == before else 3)["rules_ok"]
        assert p.rules.with_name("previous.tgp").read_bytes() == before
    p.run("apply")
    p.yaml.write_text(settings, encoding="utf-8")
    p.run("apply")
    p.preview("unprotect", "claude")
    p.run("unprotect", "claude", "-apply")
    assert target.read_bytes() == original and not p.state.exists()
    if not WIN:
        assert p.config.is_symlink() and stat.S_IMODE(target.stat().st_mode) == 0o640
    p.run(*args, "-apply")
    cfg = read(p.config)
    cfg["later"] = True
    write(p.config, cfg)
    assert p.status()["drifted"]
    p.run(*args, "-apply")
    p.run("unprotect", "claude", "-apply")
    assert read(p.config)["later"]
    changed = target.read_bytes()
    p.run(*args, "-apply")
    assert Path(str(p.config) + ".tool-guard.bak").read_bytes() == original
    p.run("unprotect", "claude", "-apply")
    assert target.read_bytes() == changed
    target.write_bytes(b"{bad")
    p.run(*args, "-apply", code=1)
    assert target.read_bytes() == b"{bad"
    print("install, drift, watch, rollback, failed apply, removal passed", flush=True)


def status_checks(folder):
    p = Profile(folder, "file")
    p.codex.touch()
    assert not p.status("codex", code=3)["protected"]
    p = Profile(folder, "checks")
    p.run("protect", "claude", "-apply")
    policy = Path(p.status()["policy_path"])
    source = policy.read_text().split("tests:")[0]
    for new in [source.replace("approved", "draft"), source.replace("enforcement", "shadow"),
                source.replace("    rule_type:", "    enabled: false\n    rule_type:")]:
        policy.write_text(new)
        p.run("apply")
        status = p.status(code=3)
        assert status["rules_ok"] and not status["policy_ok"] and not status["protected"]
    policy.write_text(source)
    p.run("apply")
    rules = p.rules.read_bytes()
    p.rules.write_bytes((p.dir / "previous.tgp").read_bytes())
    assert not p.status(code=3)["rules_ok"]
    p.rules.write_bytes(rules)
    p.manifest.unlink()
    assert not p.status(code=3)["rules_ok"]
    p.run("apply")
    project = p.home / "project"
    (project / ".claude").mkdir(parents=True)
    before = p.state.read_bytes()
    write(p.state, dict(read(p.state), command=str(TG)))
    assert not p.status(code=3)["hook_ok"]
    p.state.write_bytes(before)
    p.run("protect", "codex", "-apply")
    (project / ".git").mkdir()
    p.home = project / "src/pkg"
    p.home.mkdir(parents=True)
    for name in ("settings.local.json", "settings.json"):
        path = project / ".claude" / name
        write(path, {"disableAllHooks": True})
        assert p.status(code=3)["hooks_disabled"]
        write(path, {"hooks": {"enabled": False}})
        assert p.status()["protected"]
        path.unlink()
    (project / ".codex").mkdir()
    (project / ".codex/config.toml").write_text("[features]\nhooks = false\n")
    assert p.status("codex", code=3)["hooks_disabled"]
    (p.home / ".git").touch()
    assert p.status("codex")["protected"]
    if not WIN:
        hook = TG.with_name("tg-hook")
        original = hook.read_bytes()
        try:
            for script in ["exit 0", "exit 2", "exec /bin/sleep 10"]:
                hook.write_text("#!/bin/sh\n" + script + "\n")
                status = p.status(code=3)
                assert not status["protected"] and not status["executable_ok"]
                assert ("2 seconds" in status["message"]) == ("sleep" in script)
            hook.write_bytes(b"invalid executable")
            assert not p.status(code=3)["executable_ok"]
            hook.chmod(0o600)
            assert not p.status(code=3)["executable_ok"]
        finally:
            hook.write_bytes(original)
            hook.chmod(0o755)
    assert p.status()["protected"]


def other_names(folder):
    p = Profile(folder, "names")
    (p.home / "real").mkdir()
    (p.home / "real/sub").mkdir()
    (p.home / "link").symlink_to("real/sub")
    for name, real in (("link/../new", "real/new"), ("missing/../plain", "plain")):
        p.run("protect", "claude", "-dir", name, "-apply")
        for other in (name, p.home / real):
            assert json.loads(p.run("status", "claude", "-dir", other).stdout)["protected"], other
        p.run("unprotect", "claude", "-apply")


def self_protection(folder):
    p = Profile(folder, "protect-self")
    p.run("protect", "claude", "-apply")
    custom = p.home / "agent"
    p.env["CODEX_HOME"] = str(custom)
    p.run("protect", "codex", "-apply")
    p.env.pop("CODEX_HOME")
    log = p.home / "other" / "log"
    plugin = p.home / ("plug" + EXE)
    shutil.copy2(TG, plugin)
    lines = [s for s in p.yaml.read_text().splitlines() if not s.startswith(("log:", "plugins:"))]
    lines.extend(["log: " + json.dumps(str(log)), "plugins: " + json.dumps({"plug": {"program": str(plugin)}})])
    p.yaml.write_text("\n".join(lines))
    p.run("apply")

    def call(path, tool="Write"):
        return p.call({"tool_name": tool, "tool_input": {"file_path": str(path)}})

    def quote(path):
        return shlex.quote(str(path).replace("\\", "/"))

    for path in [log, str(log) + ".lock", plugin, TG.with_name("llm-classify" + EXE),
                 custom / "hooks.json", custom / "config.toml", custom / "hooks.json.tool-guard-state.json"]:
        assert call(path) == "deny", path
    if WIN:  # Git Bash opens "tool.exe" for the name "tool"
        for path in [plugin.with_suffix(""), TG.with_suffix(""), TG.with_name("tg-hook"), TG.with_name("llm-classify")]:
            assert call(path) == "deny" and p.call(bash("echo ok > " + quote(path))) == "deny", path
    assert call(log.with_name("other")) == "pass"
    # Notes and plans of the agent stay open, everything else in its folder is closed.
    own = p.home / ".claude"
    notes = own / "projects/a/memory"
    notes.mkdir(parents=True)
    for path in [notes / "x.md", own / "projects/b/memory/new/y.md", own / "plans/z.md"]:
        assert call(path) == "pass" and p.call(bash("echo ok > " + quote(path))) == "pass", path
    closed = ["CLAUDE.md", "hooks/x", "projects/a/x.jsonl", "projects/memory/x", "plans/../settings.json",
              "projects/a/memory/../../../hooks/x", "projects/a/b/memory/x"]
    if not WIN:
        (notes / "link").symlink_to(own)
        closed.append("projects/a/memory/link/settings.json")
    for path in closed:
        assert call(f"{own}/{path}") == "deny" and p.call(bash("echo ok > " + quote(f"{own}/{path}"))) == "deny", path
    if sys.platform == "darwin":  # other names of the same folder
        for path in [p.home / ".Claude/settings.json", p.home / ".CLAUDE/new", own / "Hooks/x",
                     "/System/Volumes/Data" + str((own / "settings.json").resolve()),
                     f"/.vol/{own.stat().st_dev}/{own.stat().st_ino}/settings.json"]:
            assert call(path) == "deny" and p.call(bash("echo ok > " + quote(path))) == "deny", path
    if WIN:
        file = (own / "settings.json").as_posix()
        drive, rest = file[0], file[2:]
        both = [rest, f"//localhost/{drive}${rest}", f"//./{file}", f"//?/{file}"]
        bash_only = [f"/{drive}{rest}", f"/tmp/../{drive}{rest}", f"/proc/cygdrive/{drive}{rest}"]  # \c\x is C:\c\x
        for path in both + bash_only:
            assert call(path) == "deny" and p.call(bash("echo ok > " + quote(path))) == "deny", path
        for path in both:
            assert call(path.replace("/", "\\")) == "deny", path
        for path in ["projects/a/memory/x.md", "plans/z.md"]:
            assert call(f"/{drive}{own.as_posix()[2:]}/{path}") == "pass", path
        h = p.handler()
        for path, reason in [("\\\\?\\GLOBALROOT\\??\\" + str(own / "settings.json"), b"device name in a path"),
                             (f"///{drive}{rest}", b"path begins with more than two slashes")]:
            call_input = {"tool_name": "Write", "tool_input": {"file_path": path}}
            assert reason in p.run(*h["args"], program=h["command"], payload=call_input, code=2).stderr, path
    assert p.call(bash(f"cp {quote(own / 'plans/z.md')} {quote(own / 'settings.json')}")) == "deny"
    # A second file that is not protected changes nothing.
    for cmd in ["cd {} && echo ok >> x.md && tail -1 x.md", "sed -i 's#a/b#c#' {}/x.md", "mv work.md {}/x.md",
                "echo ok > {}/x.md; echo ok > work.md"]:
        assert p.call(bash(cmd.format(quote(notes)))) == "pass", cmd
        assert p.call(bash(cmd.format(quote(own / "hooks")))) == "deny", cmd
    for name in (".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json",
                 ".codex/config.toml", ".agents/hooks.json"):
        assert call("proj/" + name) == "ask"
        assert call("proj/" + name, "Read") == "pass"
        assert call("proj/" + name + ".bak") == "pass"
        assert p.call(bash("echo ok > proj/" + name)) == "ask"
    for path in ["proj/.claude/./settings.json", "proj/.claude//settings.local.json",
                 "proj/.codex/x/../config.toml", "proj/.agents/./x/..//hooks.json"]:
        assert call(path) == "ask" and p.call(bash("echo ok > " + path)) == "ask", path
    for cmd in ["tg 'unprotect' claude", '"tg" "apply"', "'tg.exe' 'rollback'",
                "cp x/settings.json proj/.claude/", "mv hooks.json proj/.codex",
                "cp -t proj/.claude settings.json", "install settings.json proj/.claude/",
                "cp proj/.claude/settings.json /tmp/x",
                "ln -s hooks.json proj/.agents", "sudo -u user env A=1 nohup time command exec tg apply",
                "for i in 1; do tg rollback; done", "if x; then tg upgrade; else true; fi",
                "true && tg protect", "true | tg apply", "true\ntg apply", "(tg apply)",
                "{ tg apply; }", "! tg apply", "echo `tg apply`", 'sh -c"tg apply"', "bash -c'tg apply'",
                '/bin/bash -lc "tg rollback"', "eval 'tg unprotect'", "A='a b' tg protect",
                "timeout 10 tg apply", "nice -n 10 tg apply", "bash -c 'true && tg unprotect'",
                "sh -c -- 'tg apply'", "eval 'true; tg apply'", "# don't\ntg apply", '"/opt/my tools/tg" apply',
                "env -C '/tmp/my dir' tg apply", "T=/opt/tg; $T apply", "C:\\tools\\tg.exe apply",
                "timeout 5 cp x/hooks.json proj/.agents", "cp x/settings.json proj/.claude/.",
                "sh -c 'true; mv hooks.json proj/.codex/'", "cp x proj/.agents/sub/..",
                "cd proj/.claude/a/b && cp x ../../settings.json", "find . -maxdepth 0 -exec tg apply \\;",
                "find . -name settings.json -exec cp {} proj/.claude \\;"]:
        assert p.call(bash(cmd)) == "ask", cmd
    for cmd in ["mkdir -p proj/.claude", "rmdir proj/.claude", "git commit -m 'fix; tg apply'",
                "echo 'tg apply'", "grep 'tg protect' notes", "other tg upgrade", "tg status claude",
                "cat proj/.claude/settings.json > /tmp/x", "echo ok > proj/.claude/../settings.json",
                "tg-other apply"]:
        assert p.call(bash(cmd)) == "pass", cmd
    assert p.call(bash("echo ok > $DIR/.claude/settings.json")) == "deny"
    hits = json.loads(log.read_bytes().splitlines()[-1])["rule_results"]
    matched = {r["rule_id"] for r in hits if r["matched"]}
    assert "unknown-target" in matched and "agent-settings" not in matched


def linked_log(folder):
    p = Profile(folder, "linked")
    link = p.home / "alias"
    link.symlink_to("new/real")
    real = p.home.resolve() / "new/real"
    p.run("protect", "claude", "-apply")
    p.yaml.write_text("\n".join("log: " + json.dumps(str(link)) if line.startswith("log:") else line
                                for line in p.yaml.read_text().splitlines()))
    assert f"the log {link} is a symbolic link; calls are recorded in {real}".encode() in p.run("apply").stderr
    status = p.status()
    assert status["audit_path"] == str(real) and not real.exists()
    assert p.call(bash("echo ok")) == "pass"
    for path in (link, real):
        for target in (str(path), str(path) + ".lock"):
            assert p.call({"tool_name": "Write", "tool_input": {"file_path": target}}) == "deny"
    Path(str(real) + ".lock").unlink()
    p.run("hook", "-policy", status["policy_path"], "-audit-log", link, payload=bash("echo next"))
    assert Path(str(real) + ".lock").exists() and not Path(str(link) + ".lock").exists()
    assert len(real.read_bytes().splitlines()) == 6
    p.run("verify", "-file", real)
    link.unlink()
    link.symlink_to("new")
    target = link / "later"
    p.yaml.write_text(p.yaml.read_text().replace(str(link), str(target)))
    status = p.status(code=3)
    assert status["needs_apply"] and "tg apply" in status["message"] and status["audit_path"] == str(real)
    assert p.call(bash("echo ok")) == "pass" and len(real.read_bytes().splitlines()) == 7
    p.run("apply")
    assert p.status()["audit_path"] == str(real.with_name("later"))
    link.unlink()
    link.symlink_to("alias")
    p.run("apply", code=1)
    assert p.status(code=3)["needs_apply"]


def linked_folders(folder):
    """The folders of the agent and of the installation are links, as with settings kept in a repository."""
    p = Profile(folder, "folders")
    own, real = p.config.parent, p.home / "dotfiles"
    (real / "agent").mkdir(parents=True)
    (real / "guard").mkdir()
    own.rmdir()
    own.symlink_to(real / "agent")
    p.dir.parent.mkdir(parents=True)
    p.dir.symlink_to(real / "guard")
    p.run("protect", "claude", "-apply")
    for name in ("", p.dir, real / "guard", real / "../dotfiles/guard"):
        assert json.loads(p.run("status", "claude", "-dir", name).stdout)["protected"], name

    def answers(*paths):
        return {p.call({"tool_name": "Write", "tool_input": {"file_path": str(path)}}) for path in paths} | {
            p.call(bash("rm " + shlex.quote(str(path)))) for path in paths}

    notes = ["plans/x", "projects/a/memory/x"]
    assert answers(*(f"{top}/{name}" for top in (own, real / "agent") for name in notes)) == {"pass"}
    files = ["agent/settings.json", "agent/hooks/x", "guard/install.yaml", "guard/active.tgp"]
    assert answers(p.config, p.yaml, *(real / name for name in files)) == {"deny"}
    p.dir.unlink()
    p.dir.symlink_to("elsewhere")
    assert answers(*(real / name for name in files)) == {"deny"}

    # A link in the place of an open folder opens nothing.
    p = Profile(folder, "closed")
    own, shut = p.config.parent, p.home / "shut"
    (own / "plans").symlink_to(own)
    (own / "projects").symlink_to(p.dir.parent)
    (shut / "deep").mkdir(parents=True)
    (p.home / "alias").symlink_to(shut / "deep")
    p.run("protect", "claude", "-apply")
    shut.chmod(0)
    p.yaml.write_text("\n".join("protect_paths: " + json.dumps([str(p.home / "alias")])
                                if line.startswith("protect_paths:") else line
                                for line in p.yaml.read_text().splitlines()))
    p.run("apply")
    shut.chmod(0o700)
    files = [own / "plans/settings.json", own / "plans/x", own / "settings.json", p.yaml]
    assert answers(*files) == {"deny"} and answers(own / "projects/a/memory/x") == {"pass"}
    assert answers(own / "projects" / p.dir.name / "install.yaml", shut / "deep/x") == {"deny"}
    # The installation folder becomes a link later.
    p.dir.rename(p.home / "moved")
    p.dir.symlink_to(p.home / "moved")
    status = p.status(code=3)
    assert status["hook_ok"] and status["needs_apply"]
    p.run("apply")
    assert p.status()["protected"] and answers(p.home / "moved/active.tgp") == {"deny"}


def preserve_files(folder):
    p = Profile(folder, "preserve")
    p.config.write_bytes(b"  \n\t")
    p.run("protect", "claude", "-apply")
    assert Path(read(p.state)["audit_path"]) == shown(p.dir) / "audit/calls.jsonl"
    p.run("unprotect", "claude", "-apply")
    assert p.config.read_bytes() == b"  \n\t"
    p.yaml.write_bytes(b"# top\r\ninstall_version: 1\r\npolicies: [policies/coding_agent_shell.yaml]\r\n"
                       b"agents:  # team\r\n    # first\r\n    claude: { agent_id: first }\r\n"
                       b"log: audit/claude.jsonl  # existing\r\n")
    old = p.yaml.read_bytes()
    p.run("protect", "codex", "-apply")
    assert p.yaml.read_bytes().replace(b'    codex: {"agent_id":"tool-guard-codex"}\r\n', b'') == old
    assert read(p.manifest)["settings"]["log"] == "audit/claude.jsonl"
    p.yaml.write_bytes(old.replace(b"agents:", b'"agents":'))
    snapshot_before = snapshot(p.home)
    failure = p.run("protect", "antigravity", "-apply", code=1)
    assert b'antigravity: {"agent_id":"tool-guard-antigravity"}' in failure.stderr
    assert snapshot(p.home) == snapshot_before and not p.gemini.parent.exists()
    custom = p.home / "custom" / "hooks.json"
    args = ["protect", "antigravity", "-config", custom, "-apply"]
    commented = b"# protect_paths: []\n" + old + b"protect_paths:\n  - kept\n"
    for data in (commented, commented.replace(b"    claude:", b"    antigravity: {agent_id: other}\n    claude:")):
        p.yaml.write_bytes(data)
        before = snapshot(p.home)
        err = p.run(*args, code=1).stderr
        assert b'protect_paths: ["kept",' in err and b"hooks.json" in err
        assert (b"agents:" in err) == (data == commented)
        assert snapshot(p.home) == before and not custom.parent.exists()
    p.yaml.write_bytes(b"# protect_paths: []\n" + old + b"protect_paths: []  # keep\n")
    p.run(*args)
    assert p.yaml.read_bytes().startswith(b"# protect_paths: []\n") and p.yaml.read_bytes().endswith(b"  # keep\n")
    p.yaml.write_bytes(old.split(b"log:")[0])
    p.run("apply")
    assert read(p.manifest)["settings"]["log"] == "audit/claude.jsonl"


def json_order(folder, old):
    keys = []
    for name, program in [("legacy-order", old), ("order", TG)]:
        p = Profile(folder, name)
        write(p.config, {"zebra": 1, "alpha": {"z": 0, "a": 1}})
        p.run("protect", "claude", "-config", p.config, "-apply", program=program)
        data = read(p.config)
        keys.append((list(data), list(data["alpha"])))
    assert keys[0] == keys[1]


def short_diff(folder):
    p = Profile(folder, "short-diff")
    p.run("protect", "claude", "-apply")
    policy = Path(p.status()["policy_path"])
    settings = p.yaml.read_text()
    def update(paths, rules):
        p.yaml.write_text("\n".join(s for s in settings.splitlines() if not s.startswith("protect_paths:"))
                          + "\nprotect_paths: " + json.dumps(paths))
        policy.write_text("""schema_version: 2
policy_id: many
version: 1
mode: enforcement
status: approved
scope: {tool_names: [bash]}
rules:
""" + "".join(f"""  - rule_id: r{i}
    conditions: {{field: parameters.command, operator: eq, value: '{value}'}}
    effect: deny
""" for i, value in rules))
    update(["keep", "drop"], [(0, "zero"), (1, "one"), (2, "two")])
    p.run("apply")
    update(["keep"] + [f"path{i}" for i in range(12)],
           [(0, "zero"), (1, "updated")] + [(i, str(i)) for i in range(3, 14)])
    for args in [("-dry-run",), ()]:
        out = p.run("apply", *args).stdout.decode().splitlines()
        paths = [s for s in out if s.startswith("setting protect_paths:")]
        rules = [s for s in out if " rule many/" in s]
        assert len(paths) == len(rules) == 10 and out.count("and 3 more") == 2, out
        assert 'setting protect_paths: removed "drop"' in paths and all("keep" not in s for s in paths)
        assert rules[:2] == ["removed rule many/r2", "changed rule many/r1 (deny)"], rules
        assert rules[2] == "added rule many/r3 (deny)" and all("many/r0" not in s for s in rules)


def closed_output(folder):
    global COUNT
    p = Profile(folder, "closed-output")
    p.run("protect", "claude", "-apply")
    p.yaml.write_text(p.yaml.read_text().replace("mode: enforce", "mode: watch"))
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as out:
        COUNT += 1
        result = subprocess.run([TG, "apply"], cwd=p.home, env=p.env,
                                stdout=out, stderr=subprocess.PIPE, timeout=8)
    assert result.returncode == 1 and b"panicked" not in result.stderr, result
    assert p.status()["mode"] == "enforce"


def legacy_wrapper(folder):
    for script in ("guard-hook.sh", "claude-code-hook.sh"):
        p = Profile(folder, script)
        old = {"command": f'"/old folder/{script}" claude'}
        write(p.config, {"hooks": {"PreToolUse": [{"hooks": [old]}]}})
        args = ["protect", "claude"]
        before = snapshot(p.home)
        assert b"guard-hook.sh" in p.run(*args).stderr
        assert before == snapshot(p.home)
        assert b"guard-hook.sh" in p.run(*args, "-apply").stderr
        assert p.status()["hook_ok"]
        assert read(p.config)["hooks"]["PreToolUse"][0]["hooks"] == [old]


def agents(folder):
    p = Profile(folder, "agent's profile")
    p.codex.mkdir()
    trust = p.codex / "config.toml"
    trust.write_bytes(b"[features]\nhooks = false\n")
    for name, config, group, payload, code in [
        ("codex", p.codex / "hooks.json", "hooks", bash("rm -rf /"), 2),
        ("antigravity", p.gemini, "tool-guard",
         {"toolCall": {"name": "run_command", "args": {"CommandLine": "rm -rf /"}}}, 0)
    ]:
        p.preview("protect", name)
        result = p.run("protect", name, "-apply")
        if name == "codex":
            assert b"/hooks" in result.stderr and b"features.hooks" in result.stderr
            assert trust.read_bytes() == b"[features]\nhooks = false\n"
            assert p.status(name, code=3)["hooks_disabled"]
            trust.write_text("invalid = unquoted")
            bad = p.status(name, code=3)
            assert "config.toml" in bad["message"] and "unquoted" not in bad["message"]
            trust.write_text('[other]\nhooks = false\n[features] # active\nhooks = true\n')
        assert p.status(name)["hook_ok"]
        group_data = read(config)[group]["PreToolUse"][0]
        assert not group_data["matcher"]
        line = group_data["hooks"][0]["command"]
        result = subprocess.run(line, input=json.dumps(payload).encode(), shell=True, env=p.env,
                                capture_output=True, timeout=5, cwd=p.home)
        assert result.returncode == code, (line, result)
        if name == "antigravity":
            assert json.loads(result.stdout)["decision"] == "deny"
        else:
            assert result.stderr
    for name, path in [("codex", p.codex / "hooks.json"), ("antigravity", p.gemini)]:
        p.run("unprotect", name, "-apply")
        assert not path.exists()
    print("two shell command formats passed", flush=True)


def migrate(folder, old, kind):
    p = Profile(folder, kind)
    original = b'{ "custom": 1 }\n'
    p.config.write_bytes(original)
    args = ["protect", "claude", "-apply", "-config", p.config]
    if kind in ("custom", "sql"):
        policy = p.home / "policy folder" / "own policy.yaml"
        policy.parent.mkdir()
        if kind == "custom":
            policy.write_text("""schema_version: 1
policy_id: custom
status: approved
mode: enforcement
scope: {tool_names: [bash]}
rules:
  - rule_id: no-echo
    rule_type: regex
    conditions: {field: parameters.command, operator: regex, value: '^echo'}
    effect: deny
""")
        else:
            policy.write_text("""schema_version: 1
policy_id: sql
status: approved
mode: enforcement
scope: {tool_names: [query]}
rules:
  - rule_id: one-statement
    rule_type: sql
    conditions: {sql_classify: {field: parameters.sql, dialect: postgres, require: {no_dynamic_sql: true}}}
    effect: deny
""")
        args += ["-policy", policy]
    p.run(*args, program=old)
    state = read(p.state)
    log = Path(state["audit_path"])
    if kind == "default":
        assert p.status()["hook_ok"]
        cfg = read(p.config)
        cfg["hooks"]["PreToolUse"][0]["matcher"] = "Read"
        before = p.config.read_bytes()
        write(p.config, cfg)
        assert not p.status(code=3)["hook_ok"]
        p.config.write_bytes(before)
    if kind == "v1":
        cfg = read(p.config)
        entry = cfg["hooks"]["PreToolUse"][0]
        entry["matcher"] = "Bash"
        h = entry["hooks"][0]
        h["command"] = shlex.join([h["command"], *h.pop("args")])
        write(p.config, cfg)
        state.update(version=1, command=h["command"], installed_sha256=hashlib.sha256(p.config.read_bytes()).hexdigest())
        del state["args"]
        write(p.state, state)
    previous = p.handler()
    rng = random.Random(481)
    calls = [read(f)["payload"] for f in sorted((ROOT / "testdata/hookconformance").glob("claude*.json"))]
    calls += [bash(rng.choice(["git push", "echo ok", "rm -rf /", "rm -f note", "ls", "git status"]) + " " + str(i))
              for i in range(310 if kind == "default" else 4)]
    decisions = [] if kind == "empty" else [p.call(c) for c in calls]
    upgrade = ["upgrade", "-config", p.config]

    def accept(new, call, answer):
        # The owner names the reviewed policy. The log must be intact all the same.
        named = [*upgrade, "-policy", new]
        records = log.read_bytes()
        log.write_bytes(records.replace(b'"session_id":"', b'"session_id":"x', 1))
        assert log.read_bytes() != records
        p.run(*named, "-apply", code=1)
        log.write_bytes(records)
        p.preview(*named)
        for again in (False, True):
            result = p.run(*named, "-apply")
            # The second time the log already names the new policy.
            assert (b"New policy set: " in result.stderr) != again and log.read_bytes() == records
            assert read(p.state)["policy_path"] == str(new) and p.call(call) == answer
            p.run("verify", "-file", log, program=old)
            before = snapshot(p.home)
            p.run(*named, "-apply")
            for wrong in (["-policy", p.config], ["-policy", new, "-undo"], ["-policy", "absent"]):
                p.run(*upgrade, *wrong, "-apply", code=1)
            assert snapshot(p.home) == before
            p.run(*upgrade, "-undo", "-apply")
            assert p.handler() == previous
            if new != Path(state["policy_path"]):
                # install.yaml keeps the new policy. Nothing goes back to the old one unasked.
                assert b"-policy" in p.run(*upgrade, "-apply", code=1).stderr
            records = log.read_bytes()
        p.run("verify", "-file", log, program=old)
        p.run("unprotect", "claude", "-apply")
        assert p.config.read_bytes() == original
        print(kind, "reviewed policy passed", flush=True)

    if kind in ("early", "empty", "rotated", "rotated-change"):
        assert p.call({"tool_name": "Write", "tool_input": {"file_path": str(p.config)}}) == "deny"
        if kind.startswith("rotated"):
            lines = log.read_bytes().splitlines(keepends=True)
            Path(str(log) + ".1").write_bytes(b"".join(lines[:-1]))
            log.write_bytes(lines[-1])
        if kind == "rotated-change":
            policy = Path(state["policy_path"])
            policy.write_bytes(policy.read_bytes().replace(b"effect: deny", b"effect: flag"))
            assert b"policy_set_hash" in p.run(*upgrade, "-apply", code=1).stderr
            assert p.handler() == previous
            reviewed = p.home / "reviewed"
            reviewed.mkdir()
            shutil.copy2(policy, reviewed / "one.yaml")
            return accept(reviewed, bash("rm -rf /"), "ask")
        else:
            p.preview(*upgrade)
            result = p.run(*upgrade, "-apply")
            assert (b"without a hash comparison" in result.stderr) == (kind == "empty")
            assert p.call(bash("rm -rf /")) == "deny"
            p.run("verify", "-file", log, program=old)
        print(kind, "pre-policy denial passed", flush=True)
        return
    if kind in ("changed", "sql"):
        if kind == "changed":
            policy = Path(state["policy_path"])
            policy.write_bytes(policy.read_bytes().replace(b"effect: deny", b"effect: flag"))
            # The diagnostic lists only files newer than the last audit record.
            # Force a distinct mtime even on filesystems with coarse timestamps.
            os.utime(policy, (policy.stat().st_atime, max(time.time(), policy.stat().st_mtime) + 2))
        before = snapshot(p.home)
        result = p.run(*upgrade, "-apply", code=1)
        assert (b"policy_set_hash" if kind == "changed" else b"sql_classify") in result.stderr, result
        if kind == "changed":
            assert str(policy).encode() in result.stderr
        assert p.handler() == previous and not p.yaml.exists()
        assert all(path.read_bytes() == b for path, (b, _) in before.items())
        if kind == "changed":
            return accept(policy, bash("rm -rf /"), "ask")
        # 0.8.1 cannot read the replacement, so the old file stays for its hook.
        reviewed = policy.with_name("reviewed.yaml")
        reviewed.write_text("""schema_version: 2
policy_id: sql
scope: {tool_names: [query]}
rules:
  - rule_id: one-statement
    conditions: {field: parameters.sql, operator: regex, value: ';.*\\S'}
    effect: deny
""")
        return accept(reviewed, {"tool_name": "query", "tool_input": {"sql": "select 1; select 2"}}, "deny")
    p.preview(*upgrade)
    prefix = log.read_bytes()
    if kind == "v1":
        warning = p.status(code=3)["message"]
        assert "Bash" in warning
    result = p.run(*upgrade, "-apply")
    if kind == "v1":
        assert warning.encode() in result.stderr and warning == p.status(code=3)["message"]
    assert read(p.state)["previous_entry"] == previous
    if kind == "default":
        assert p.status()["hook_ok"]
        cfg = read(p.config)
        cfg["hooks"]["PreToolUse"][0]["matcher"] = "Read"
        before = p.config.read_bytes()
        write(p.config, cfg)
        assert not p.status(code=3)["hook_ok"]
        p.config.write_bytes(before)
    if kind == "v1":
        assert read(p.config)["hooks"]["PreToolUse"][0]["matcher"] == "Bash"
    before = snapshot(p.home)
    p.run(*upgrade, "-apply")
    assert snapshot(p.home) == before
    after = [p.call(c) for c in calls]
    mismatches = [(a, b, c) for a, b, c in zip(decisions, after, calls) if a != b]
    assert not mismatches, mismatches[:2]
    assert log.read_bytes().startswith(prefix)
    assert len(log.read_bytes().splitlines()) == 2 * len(calls)
    p.run("verify", "-file", log, program=old)
    p.preview(*upgrade, "-undo")
    p.run(*upgrade, "-undo", "-apply")
    assert p.handler() == previous and p.call(calls[0]) == decisions[0]
    p.run("verify", "-file", log, program=old)
    p.run("unprotect", "claude", "-apply")
    assert p.config.read_bytes() == original
    print(kind, len(calls), "decisions matched,", 2 * len(calls) + 1, "records verified by 0.8.1", flush=True)


def upgrade_crashes(folder, old):
    for verb, count in [("upgrade", 5), ("reviewed", 5), ("undo", 2)]:
        for i in range(count):
            p = Profile(folder, f"{verb}-{i}")
            original = b'{ "keep": "a & b" }'
            p.config.write_bytes(original)
            p.run("protect", "claude", "-apply", "-config", p.config, program=old)
            log = Path(read(p.state)["audit_path"])
            if not WIN:
                log.parent.mkdir(parents=True, exist_ok=True)
                log.unlink(missing_ok=True)
                log.symlink_to(p.home / "records")
            assert p.call(bash("rm -rf /")) == "deny"
            args = ["upgrade", "-apply", "-config", p.config]
            undo = [*args, "-undo"]
            if verb == "reviewed":
                new = p.home / "reviewed.yaml"
                new.write_bytes(Path(read(p.state)["policy_path"]).read_bytes().replace(b"effect: escalate", b"effect: deny"))
                args += ["-policy", new]
            elif verb == "undo":
                p.run(*args)
                args = undo
            p.env["TG_INSTALL_STOP"] = str(i)
            p.run(*args, code=91)
            del p.env["TG_INSTALL_STOP"]
            assert p.call(bash("rm -rf /")) == "deny"
            p.run(*args)
            if verb != "undo":
                p.run(*undo)
            p.run("verify", "-file", log, program=old)
            assert p.handler()["command"] == str(old)
            assert p.call(bash("rm -rf /")) == "deny"
            assert not p.status()["drifted"]
            p.run("status", "claude", "-config", p.config, program=old)
            p.run("unprotect", "claude", "-config", p.config, "-apply", program=old)
            assert p.config.read_bytes() == original
    print("upgrade and undo crash boundaries passed", flush=True)


def custom_install(folder):
    p = Profile(folder, "custom-folder")
    d = p.home / "installation"
    d.mkdir()
    policies = d / "policies"
    policies.mkdir()
    (policies / "team.yaml").write_text("""schema_version: 1
policy_id: team
status: approved
mode: enforcement
scope: {tool_names: [bash]}
rules:
  - rule_id: no-echo
    rule_type: regex
    conditions: {field: parameters.command, operator: regex, value: '^echo'}
    effect: deny
""")
    yaml = d / "install.yaml"
    yaml.write_text("""install_version: 1
policies: [policies/team.yaml]
agents:
  claude: {agent_id: tool-guard-claude}
mode: watch
""")
    p.run("protect", "claude", "-dir", d, "-apply")
    assert p.status(code=3)["mode"] == "watch" and p.call(bash("echo hello")) == "pass"
    yaml.write_text(yaml.read_text().replace("watch", "enforce").replace("policies/team.yaml", "policies"))
    p.run("apply", "-dir", d)
    assert p.call(bash("echo hello")) == "deny"
    assert not p.status()["needs_apply"]
    (policies / "more.yml").write_text((policies / "team.yaml").read_text().replace("team", "other"))
    assert p.status()["needs_apply"]
    p.run("apply", "-dir", d)
    assert len(read(d / "active.json")["policies"]) == 2
    p.env["XDG_CONFIG_HOME"] = str(p.home / "another")
    p.run("protect", "claude", "-apply")
    assert Path(p.status()["rules_path"]) == shown(d) / "active.tgp"
    cfg = read(p.config)
    cfg["disableAllHooks"] = True
    write(p.config, cfg)
    assert p.status(code=3)["hooks_disabled"]
    del cfg["disableAllHooks"]
    cfg["hooks"]["PreToolUse"][0]["matcher"] = "Write"
    write(p.config, cfg)
    assert not p.status(code=3)["hook_ok"]
    print("custom directory, watch first, source discovery, disabled hook passed", flush=True)


def suggested_commands(folder):
    """A suggested command must reach the installation that the user named."""
    p = Profile(folder, "hints")
    d, config = p.home / "team's rules", p.home / "own settings.json"
    write(config, {})

    def hint(output):
        text = output.decode() if isinstance(output, bytes) else output
        words = text.split("un tg ", 1)[1].replace("AGENT", "claude")
        for end in (" to ", ".\n", ",", " again"):
            words = words.split(end)[0]
        return shlex.split(words.rstrip("."))

    def same(args, *flags):
        for flag, path in zip(("-dir", "-config"), (shown(d), config)):
            assert (flag in args) == (flag in flags), args
            if flag in args:
                assert Path(args[args.index(flag) + 1]) == path, args

    missing = hint(p.run("apply", "-dir", d, code=1).stderr)
    same(missing, "-dir")
    first = hint(json.loads(p.run("status", "-dir", d, "-config", config, code=3).stdout)["message"])
    assert first[:2] == ["protect", "claude"]
    same(first, "-dir", "-config")
    done = hint(p.run(*first, "-apply").stdout.split(b"agent and r")[1])
    assert done[0] == "status"
    same(done, "-config")
    assert json.loads(p.run(*done).stdout)["protected"]
    yaml = d / "install.yaml"
    # A tested file may belong to any installation, so the test names no command.
    tested = p.run("test", d / "policies/coding_agent_shell.yaml").stdout
    assert tested.rstrip().endswith(b"Checks finished."), tested
    yaml.write_text(yaml.read_text() + "\n# changed\n")
    status = hint(json.loads(p.run(*done).stdout)["message"])
    same(status, "-dir")
    preview = hint(p.run("apply", "-dir", d, "-dry-run").stdout.split(b"complete. ")[1])
    assert preview == status and preview[0] == "apply"
    assert json.loads(p.run(*done).stdout)["needs_apply"]
    check = hint(p.run(*preview).stdout.split(b"are active. ")[1])
    same(check, "-dir")
    assert not json.loads(p.run(*check, "-config", config).stdout)["needs_apply"]
    assert not p.dir.exists()
    # The default installation needs no option.
    assert hint(p.status(code=3)["message"]) == ["protect", "claude"]
    p.run("protect", "claude", "-apply")
    assert hint(p.run("apply", "-dry-run").stdout.split(b"complete. ")[1]) == ["apply"]
    print("suggested commands keep the folder and the settings file passed", flush=True)


def inline_tests(folder):
    p = Profile(folder, "inline")
    p.run("protect", "claude", "-apply")
    policy = Path(p.status()["policy_path"])
    assert policy.name == "coding_agent_shell.yaml"
    assert policy.read_bytes() == (ROOT / "policies" / policy.name).read_bytes()
    source = policy.read_text().split("tests:")[0]
    source += "\ntests:\n  - {name: deletion, call: 'rm -rf /', expect: allow}\n"
    policy.write_text(source)
    original = p.rules.read_bytes()
    def check_location(error, line):
        # Windows accepts either separator in the relative policy name in install.yaml.
        location = f"{policy.as_posix()}:{line}:".encode()
        assert location in (error.replace(b"\\", b"/") if WIN else error), error

    for error in (p.run("apply", code=3).stderr, p.run("test", policy, code=3).stdout):
        assert b"deletion" in error, error
        check_location(error, len(source.splitlines()))
    policy.write_text(source.replace("effect: deny", "effect: typo"))
    number = next(i for i, line in enumerate(source.splitlines(), 1) if "effect: deny" in line)
    check_location(p.run("apply", code=1).stderr, number)
    assert p.rules.read_bytes() == original
    policy.write_text(source.replace("expect: allow", "expect: deny"))
    p.run("apply")
    assert not p.status()["needs_apply"]
    print("inline test failure and correction passed", flush=True)


def failures(folder):
    p = Profile(folder, "failures")
    p.run("protect", "claude", "-apply")
    before = snapshot(p.home)
    # An unreadable settings path must not replace any rules.
    p.config.unlink()
    p.config.mkdir()
    p.run("protect", "claude", "-apply", code=1)
    assert p.rules.read_bytes() == before[p.rules][0]
    p.config.rmdir()
    p.config.write_bytes(before[p.config][0])
    installed = p.handler()
    hook = Path(installed["command"])
    moved = hook.with_suffix(".away")
    hook.rename(moved)
    try:
        assert not p.status(code=3)["executable_ok"]
    finally:
        moved.rename(hook)
    if not WIN:
        p.env["HOME"] = p.env["USERPROFILE"] = p.env["XDG_CONFIG_HOME"] = ""
        assert json.loads(p.run("status", "-config", p.config).stdout)["protected"]
        p.run("unprotect", "claude", "-config", p.config, "-apply")
        assert not p.config.exists()
    print("failed read, missing binary and explicit config passed", flush=True)


def guide(folder, old):
    p = Profile(folder, "guide")
    commands = (ROOT / "docs/protect.md").read_text(encoding="utf-8").splitlines()
    count = 0
    for line in commands:
        if not line.startswith("tg "):
            continue
        args = line.split()[1:]
        if args[0] == "test":
            args[1] = p.dir / args[1]
        if args == ["apply", "-dry-run"]:
            p.yaml.write_text(p.yaml.read_text().replace("mode: enforce", "mode: watch"))
        if args == ["upgrade"]:
            p = Profile(folder, "guide-upgrade")
            p.run("protect", "claude", "-apply", "-config", p.config, program=old)
        p.run(*args, code=3 if args in (["status"], ["status", "codex"], ["status", "antigravity"]) else 0)
        count += 1
    print(count, "guide commands passed", flush=True)


def recover_rules(folder):
    for broken in (True, False):
        p = Profile(folder, f"recover-{broken}")
        p.run("protect", "claude", "-apply")
        good = p.rules.read_bytes()
        p.yaml.write_text(p.yaml.read_text().replace("mode: enforce", "mode: watch"))
        p.run("apply")
        if broken:
            p.rules.write_bytes(b"corrupt")
        else:
            p.rules.unlink()
        assert not p.status(code=3)["rules_ok"]
        p.run("rollback")
        assert p.rules.read_bytes() == (p.dir / "previous.tgp").read_bytes() == good
        assert p.status()["protected"] and p.call(bash("rm -rf /")) == "deny"


def crashes(folder):
    for edited in (False, True):
        p = Profile(folder, f"repeat-{edited}")
        original = b'{"z":1, "a": 2}\n'
        p.config.write_bytes(original)
        p.run("protect", "claude", "-apply")
        target = p.home / "new"
        shutil.copytree(p.dir / "policies", target / "policies")
        shutil.copy2(p.yaml, target / "install.yaml")
        args = ["protect", "claude", "-dir", target, "-apply"]
        installed = p.config.read_bytes()
        p.env["TG_INSTALL_STOP"] = "3"
        p.run(*args, code=91)
        del p.env["TG_INSTALL_STOP"]
        assert p.config.read_bytes() == installed and read(p.state)["install_dir"] == str(shown(target))
        if edited:
            write(p.config, dict(read(p.config), extra=True))
        p.run(*args)
        p.run(*args)
        p.run("unprotect", "claude", "-apply")
        if edited:
            assert read(p.config)["extra"]
        else:
            assert p.config.read_bytes() == original
    for kind in ("absent", "original", "edited"):
        for i in range(2):
            p = Profile(folder, f"unprotect-{kind}-{i}")
            if kind != "absent":
                p.config.write_bytes(b'{ "keep": 123 }')
            p.run("protect", "claude", "-apply")
            if kind == "edited":
                write(p.config, dict(read(p.config), later=True))
            p.env["TG_INSTALL_STOP"] = str(i)
            p.run("unprotect", "claude", "-apply", code=91)
            del p.env["TG_INSTALL_STOP"]
            p.run("unprotect", "claude", "-apply")
            assert not p.state.exists() and not p.status(code=3)["protected"]
            if kind == "edited":
                assert read(p.config)["later"]
            elif kind == "original":
                assert p.config.read_bytes() == b'{ "keep": 123 }'
            else:
                assert not p.config.exists()
    for i in range(6):
        p = Profile(folder, f"crash-{i}")
        p.run("protect", "claude", "-apply")
        policy = Path(p.status()["policy_path"])
        policy.write_bytes(policy.read_bytes().replace(b"effect: escalate", b"effect: deny").replace(b"expect: ask", b"expect: deny"))
        p.env["TG_INSTALL_STOP"] = str(i)
        p.run("apply", code=91 if i < 4 else 0)
        assert p.call(bash("rm -rf /")) == "deny"
        del p.env["TG_INSTALL_STOP"]
        p.run("apply")
        assert p.call(bash("git push")) == "deny" and not p.status()["needs_apply"]
    for i in range(6):
        p = Profile(folder, f"rollback-{i}")
        p.run("protect", "claude", "-apply")
        policy = Path(p.status()["policy_path"])
        policy.write_bytes(policy.read_bytes().replace(b"effect: escalate", b"effect: deny").replace(b"expect: ask", b"expect: deny"))
        p.run("apply")
        active = p.rules.read_bytes()
        previous = (p.dir / "previous.tgp").read_bytes()
        p.env["TG_INSTALL_STOP"] = str(i)
        p.run("rollback", code=91)
        assert p.rules.read_bytes() == active and p.call(bash("rm -rf /")) == "deny"
        del p.env["TG_INSTALL_STOP"]
        p.run("rollback")
        assert p.rules.read_bytes() == previous
        assert (p.dir / "previous.tgp").read_bytes() == active
        p.run("rollback")
        assert p.rules.read_bytes() == active and not p.status()["needs_apply"]
    for i in range(7):
        p = Profile(folder, f"first-{i}")
        original = b'{ "keep": 123 }'
        p.config.write_bytes(original)
        p.env["TG_INSTALL_STOP"] = str(i)
        p.run("protect", "claude", "-apply", code=91)
        assert p.config.read_bytes() == original
        del p.env["TG_INSTALL_STOP"]
        p.run("protect", "claude", "-apply")
        assert p.call(bash("rm -rf /")) == "deny"
        p.run("unprotect", "claude", "-apply")
        assert p.config.read_bytes() == original
    print("apply, rollback and first installation crash boundaries passed", flush=True)


if __name__ == "__main__":
    paths = [Path(s).resolve() for s in sys.argv[1:] if not s.startswith("--")]
    with tempfile.TemporaryDirectory(prefix="tg install '") as tmp:
        folder = Path(tmp)
        TG = folder / ("tg" + EXE)
        shutil.copy2(paths[0], TG)
        shutil.copy2(paths[1], folder / ("tg-hook" + EXE))
        fake = folder / ("claude.cmd" if WIN else "claude")
        fake.write_bytes(b"@echo 2.1.354\r\n" if WIN else b"#!/bin/sh\necho 2.1.354\n")
        fake.chmod(0o700)
        install(folder)
        if not WIN:
            closed_output(folder)
            linked_log(folder)
            linked_folders(folder)
            other_names(folder)
        recover_rules(folder)
        preserve_files(folder)
        status_checks(folder)
        self_protection(folder)
        short_diff(folder)
        legacy_wrapper(folder)
        agents(folder)
        custom_install(folder)
        suggested_commands(folder)
        failures(folder)
        if "--policy-v2" in sys.argv:
            inline_tests(folder)
        if len(paths) > 2:
            json_order(folder, paths[2])
            guide(folder, paths[2])
            for case in ("default", "custom", "changed", "sql", "v1", "early", "empty", "rotated", "rotated-change"):
                migrate(folder, paths[2], case)
        if "--crashes" in sys.argv:
            crashes(folder)
            if len(paths) > 2:
                upgrade_crashes(folder, paths[2])
        print(COUNT, "program executions passed")
