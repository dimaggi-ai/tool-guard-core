#!/usr/bin/env python3
"""Require a verified archive digest before generating its release SBOM."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile


NOTICES = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "third_party/gitleaks/LICENSE")


def verify_notices(artifact: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    is_zip = artifact.suffix == ".zip"
    with (zipfile.ZipFile(artifact) if is_zip else tarfile.open(artifact, "r:gz")) as archive:
        names = archive.namelist() if is_zip else archive.getnames()
        for name in NOTICES:
            if names.count(name) != 1:
                raise ValueError(f"expected one copy of {name} in {artifact.name}")
            if not is_zip and not archive.getmember(name).isfile():
                raise ValueError(f"expected regular file: {name}")
            expected = (root / name).read_bytes()
            with (archive.open(name) if is_zip else archive.extractfile(name)) as source:
                if source.read(len(expected) + 1) != expected:
                    raise ValueError(f"incorrect notice: {name}")


def verify(manifest: Path, artifact: Path) -> None:
    entries = {}
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        if name in entries:
            raise ValueError(f"duplicate checksum entry: {name}")
        entries[name] = digest
    expected = entries.get(artifact.name)
    actual = hashlib.sha256(artifact.read_bytes()).hexdigest()
    if expected is None or actual != expected:
        raise ValueError(f"archive does not match clean rebuilds: {artifact.name}")
    verify_notices(artifact)
    print(f"Verified clean rebuild: {actual}  {artifact.name}", flush=True)


if __name__ == "__main__":
    manifest, artifact, document = sys.argv[1:]
    verify(Path(manifest), Path(artifact))
    subprocess.run(
        ["syft", artifact, "--output", f"spdx-json={document}", "--enrich", "all"],
        check=True,
    )
