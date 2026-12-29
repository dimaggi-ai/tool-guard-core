"""Check local Markdown links and heading fragments from the repository root."""
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit


def prose(path):
    return re.sub(r"^(```|~~~).*?^\1[^\n]*", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)


def anchors(text):
    ids = set(re.findall(r'<a\s+(?:id|name)="([^"]+)"', text))
    for title in re.findall(r"^#{1,6}[ \t]+(.+)$", text, re.M):
        title = re.sub(r"\[([^]]+)\]\([^)]*\)", r"\1", title)
        base = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
        slug = base
        i = 0
        while slug in ids:
            i += 1
            slug = f"{base}-{i}"
        ids.add(slug)
    return ids


files = subprocess.check_output(["git", "ls-files", "-z", "*.md"]).decode().split("\0")
errors = []
for path in map(Path, filter(None, files)):
    source = prose(path)
    for match in re.finditer(r"(?:\]\(\s*|^\s*\[[^]]+\]:\s*)<?([^\s)>]+)", source, re.M):
        link = urlsplit(match[1])
        if link.scheme or link.netloc:
            continue
        target = path.parent / unquote(link.path) if link.path else path
        if not target.exists() or (link.fragment and target.suffix == ".md"
                                   and unquote(link.fragment) not in anchors(prose(target))):
            errors.append(f"{path}: {match[1]}")
if errors:
    raise SystemExit("\n".join(errors))
