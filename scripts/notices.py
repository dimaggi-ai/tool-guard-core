#!/usr/bin/env python3
"""List the license declarations from the locked workspace dependency graph."""
import argparse
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--check", action="store_true")
args = parser.parse_args()
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version=1", "--locked"]))
packages = [p for p in metadata["packages"] if p["source"]]
lines = [
    "# Third-party notices",
    "",
    "This list includes build dependencies and platform-specific crates.",
    "Each link points to the version recorded in Cargo.lock.",
    "",
    "| Crate | Version | Declared license |",
    "|---|---|---|",
]
for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
    name, version, license_id = p["name"], p["version"], p["license"]
    if not license_id:
        raise SystemExit(f"Review the license file for {name} {version}")
    url = f"https://crates.io/crates/{name}/{version}"
    lines.append(f"| [{name}]({url}) | {version} | {license_id} |")

output = Path("THIRD_PARTY_NOTICES.md")
content = "\n".join(lines) + "\n"
if args.check:
    if output.read_text(encoding="utf-8") != content:
        raise SystemExit("Update THIRD_PARTY_NOTICES.md with python3 scripts/notices.py")
else:
    output.write_text(content, encoding="utf-8")
