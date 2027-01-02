"""Run the ordinary command table with commands.py TG TG-HOOK. No shell commands are executed."""
from pathlib import Path
import shutil
import sys
import tempfile

import install


PASS = [
    'git status', 'git diff', 'git diff --cached', 'git log -n 10 --oneline', 'git branch -a',
    'git checkout -b feat/test', 'git switch main', 'git pull --ff-only', 'git fetch origin',
    'git add src/main.rs', 'git add -p', "git commit -m 'update docs'",
    "git commit -m 'fix tg apply handling'", "git commit -m 'mention tg protect in readme'",
    "git commit -m 'document tg rollback and tg unprotect'", "git commit -m 'test tg upgrade path'",
    "git log --grep 'tg apply'", "git log --grep='tg apply'", "git log -S 'tg protect'",
    'git show HEAD:docs/protect.md', 'git blame crates/tg-cli/src/protect.rs', 'git stash',
    'git stash pop', 'git tag -l', 'git rev-parse HEAD', 'git merge-base main HEAD',
    'git diff HEAD~1 -- .claude/settings.json', 'git show HEAD:.claude/settings.json',
    'git log -- .claude/settings.json', 'git status -- .codex/config.toml', 'git ls-files',
    'git check-ignore .claude/settings.local.json', 'git remote -v', 'git config --list',
    'git describe --tags', 'git shortlog -sn', 'git diff --stat', 'git cherry-pick abc1234',
    'git bisect start', 'git worktree list', 'cargo build', 'cargo build --release --locked',
    'cargo test', 'cargo test --locked', 'cargo test -- tg apply', 'cargo test tg_apply',
    'cargo clippy --all-targets -- -D warnings', 'cargo fmt --check', 'cargo check',
    'cargo doc --no-deps', 'cargo metadata --format-version=1', 'cargo tree', 'cargo audit',
    'cargo bench', 'cargo clean', 'rustc --version', 'rustup show', 'rustup toolchain list',
    'cargo run -- status claude', 'cargo run -- test policies/coding_agent_shell.yaml',
    'cargo run -- lint -policy p.yaml', 'cargo run -- apply -dry-run', 'cargo test -p tg-cli protect',
    'cargo test -p tg-cli unprotect', 'cargo build --bin tg-hook', 'npm install', 'npm ci', 'npm test',
    'npm run build', 'npm run lint', 'npm outdated', 'npx eslint src/', 'npx prettier --check .',
    'node --test test.mjs', 'node -v', 'pnpm install', 'yarn test', 'bun test', 'python3 -m pytest',
    'python3 -m unittest discover -s scripts', 'python3 -m venv .venv', 'pip install -r requirements.txt',
    'pip list', 'ruff check .', 'mypy src/', 'make build', 'make test', 'make lint', 'make clean',
    'make -C engine test', 'go test ./...', 'go build ./...', 'cmake -B build', 'ninja -C build',
    'gcc -O2 -Wall test.c -o test', 'clang --version', 'cc -c foo.c', 'pytest -k test_apply',
    'python3 scripts/check-links.py', 'uv sync', 'docker ps', 'docker images', 'docker build -t myapp .',
    'docker compose up -d', 'docker compose logs --tail 50', 'docker compose down',
    'docker exec -it web sh', 'docker inspect myapp', 'docker stats --no-stream', 'docker system df',
    'kubectl get pods', 'kubectl logs deploy/api', 'kubectl describe svc/web',
    'kubectl apply -f k8s/app.yaml', 'helm list', 'terraform plan', 'terraform apply',
    "psql -c 'SELECT 1'", "sqlite3 app.db '.tables'", 'redis-cli ping', 'aws s3 ls', 'gcloud config list',
    'gh pr list', 'gh pr view 42', 'gh issue list', 'cat .claude/settings.json',
    'cat .claude/settings.local.json', 'cat .codex/config.toml', 'cat .codex/hooks.json',
    'cat .agents/hooks.json', 'cat ~/.claude/settings.json', 'less .claude/settings.json',
    'head -n 20 .claude/settings.json', 'tail -n 20 .codex/config.toml', 'jq . .claude/settings.json',
    "jq '.hooks' ~/.claude/settings.json", 'stat .claude/settings.json', 'ls -la .claude',
    'ls -la .codex', 'ls -la .agents', 'wc -l .claude/settings.json', 'file .codex/config.toml',
    'sha256sum .claude/settings.json', 'diff -u .claude/settings.json .claude/settings.local.json',
    "grep 'tg apply' docs/protect.md", "grep -rn 'tg apply' docs/", "grep -rn 'tg protect' .",
    "grep -E 'tg (apply|rollback)' README.md", "rg 'tg apply' docs/", "rg 'tg unprotect' crates/",
    "rg 'tg upgrade' .", "ag 'tg rollback' docs/", "ack 'tg protect' docs/",
    "echo 'Run tg apply to activate changes'", "echo 'Use tg protect claude'",
    "printf 'next step: tg rollback\\n'", "sed -n '1,20p' docs/protect.md",
    "awk '/tg apply/ {print}' docs/protect.md", 'vim README.md', 'nvim src/main.rs', 'nano notes.txt',
    'code .', 'vim .claude/settings.json', 'code .claude/settings.json', "find . -name '*.rs'",
    'find . -maxdepth 2 -type f', 'tree -L 2', 'du -sh target/', 'df -h', 'ps aux',
    'cat .claude/settings.json > /tmp/claude-settings-copy.json',
    'cat .claude/settings.local.json > /tmp/local-copy.json',
    'cat .codex/config.toml > /tmp/codex-config-copy.toml',
    'jq . .codex/hooks.json > /tmp/codex-hooks-copy.json',
    'jq . .agents/hooks.json > /tmp/agents-hooks-copy.json',
    'cat ~/.claude/settings.json > /tmp/user-claude-copy.json', 'cp ~/.bashrc /tmp/bashrc.bak',
    'cp ~/.gitconfig /tmp/gitconfig.bak', 'cp .env.example .env', 'cp README.md README.bak',
    'cp -r docs/ /tmp/docs-copy/', 'mv draft.md final.md', 'mkdir -p build/out', 'touch build/stamp',
    'rm build/stamp', 'rmdir build/out', 'chmod +x scripts/run.sh', 'ln -s README.md LINK.md',
    'tar -czf /tmp/backup.tar.gz src/', 'tar -tzf /tmp/backup.tar.gz', 'unzip -l archive.zip',
    'gzip -c file.txt > /tmp/file.txt.gz', 'curl -s https://example.com/health',
    'wget -qO- https://example.com', 'ssh-keygen -l -f ~/.ssh/id_ed25519.pub', 'env | sort', 'which tg',
    'command -v tg', 'tg status claude', 'tg test policies/coding_agent_shell.yaml',
    'tg lint -policy p.yaml', 'tg version', 'tg -h', 'tg verify -file audit.jsonl',
    'tg export -file audit.jsonl', 'sort data.txt | uniq -c', 'cut -d, -f1 data.csv | head',
    "tr 'a-z' 'A-Z' < notes.txt", 'xargs -I{} echo {} < list.txt', "jq -r '.name' package.json",
    "yq '.mode' install.yaml", 'base64 -d < enc.txt', 'openssl x509 -in cert.pem -text -noout',
    'date -u +%Y-%m-%dT%H:%M:%SZ', 'uname -a', 'nproc', 'free -h', 'uptime', 'echo hello > /tmp/out.txt',
    'tee /tmp/tee.txt < /dev/null',
]


def check(folder):
    p = install.Profile(folder, "home")
    policy = p.home / "policies/neutral.yaml"
    policy.parent.mkdir()
    policy.write_text("""schema_version: 1
policy_id: neutral
status: approved
mode: enforcement
scope: {tool_names: [noop_only]}
rules:
  - rule_id: one
    conditions: {field: parameters.x, operator: eq, value: never}
    effect: deny
""")
    p.home = folder / "work"
    p.home.mkdir()
    p.run("protect", "claude", "-config", p.config, "-policy", policy, "-apply")
    assert p.call(install.bash("rm -r .claude")) == "pass"
    assert len(PASS) == 220
    failures = []
    for command in PASS:
        answer = p.call(install.bash(command))
        if answer != "pass":
            failures.append((command, answer))
    print(f"{len(PASS) - len(failures)}/{len(PASS)} ordinary commands passed")
    assert not failures, failures
    # Every file argument of cp counts as a target, also the source.
    assert p.call(install.bash("cp .claude/settings.json /tmp/x")) == "ask"
    assert p.call(install.bash("cp ~/.claude/settings.json /tmp/x")) == "deny"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        install.TG = root / ("tg" + install.EXE)
        shutil.copy2(sys.argv[1], install.TG)
        shutil.copy2(sys.argv[2], root / ("tg-hook" + install.EXE))
        check(root)
