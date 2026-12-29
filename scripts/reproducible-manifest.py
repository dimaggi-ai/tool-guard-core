#!/usr/bin/env python3
"""Hash every binary and release archive listed by GoReleaser."""

import os
import shutil
import hashlib
import json
from pathlib import Path
import sys
import struct
import tarfile
import zipfile


def manifest(dist: Path) -> str:
    artifacts = json.loads((dist / "artifacts.json").read_text())
    selected = {}
    kinds = set()
    for artifact in artifacts:
        if artifact["type"] not in ("Binary", "Archive"):
            continue
        path = Path(artifact["path"])
        # GoReleaser paths are relative to its source checkout.
        relative = path.relative_to("dist")
        if ".." in relative.parts or str(relative) in selected:
            raise ValueError(f"invalid or duplicate artifact path: {path}")
        selected[str(relative)] = hashlib.sha256((dist / relative).read_bytes()).hexdigest()
        kinds.add(artifact["type"])
    if kinds != {"Binary", "Archive"}:
        raise ValueError("expected both binaries and archives in artifacts.json")
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(selected.items()))


def stamp(path: Path, epoch: int) -> None:
    # Zig writes the Windows link time into the COFF header. These unsigned
    # executables have no PE checksum. Leave the code and imports untouched.
    if path.suffix != ".exe":
        return
    data = bytearray(path.read_bytes())
    pe = struct.unpack_from("<I", data, 60)[0]
    if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<I", data, pe + 88)[0]:
        raise ValueError(f"unexpected PE header in {path}")
    struct.pack_into("<I", data, pe + 8, epoch)
    path.write_bytes(data)
    os.utime(path, (epoch, epoch))


def darwin_libs() -> None:
    # rust-lld avoids a Zig linker crash with the classifier. Keep host
    # libraries off the search path and resolve libc and libm via libSystem.
    lib = Path(shutil.which("zig")).resolve().parent / "lib/libc/darwin/libSystem.tbd"
    folder = Path("target/tbd")
    folder.mkdir(parents=True, exist_ok=True)
    for name in ("System", "c", "m"):
        shutil.copyfile(lib, folder / f"lib{name}.tbd")


def complete(dist: Path) -> str:
    result = manifest(dist)
    programs = ("tg", "tg-hook", "tg-proxy", "llm-classify")
    targets = {
        "linux_amd64": "x86_64-unknown-linux-musl",
        "linux_arm64": "aarch64-unknown-linux-musl",
        "darwin_amd64": "x86_64-apple-darwin",
        "darwin_arm64": "aarch64-apple-darwin",
        "windows_amd64": "x86_64-pc-windows-gnu",
    }
    if len(result.splitlines()) != len(targets) * (len(programs) + 1):
        raise ValueError("expected 20 programs and five archives")
    for target, triple in targets.items():
        windows = target.startswith("windows")
        extension = ".zip" if windows else ".tar.gz"
        archive, = dist.glob("tool-guard-core_*_" + target + extension)
        with (zipfile.ZipFile(archive) if windows else tarfile.open(archive)) as bundle:
            for program in programs:
                name = program + (".exe" if windows else "")
                data = bundle.read(name) if windows else bundle.extractfile(name).read()
                if data != (dist / f"{program}_{triple}" / name).read_bytes():
                    raise ValueError(f"{name} in {archive} differs from the build")
    return result


if __name__ == "__main__":
    if sys.argv[1] == "--darwin-libs":
        darwin_libs()
    elif sys.argv[1] == "--stamp":
        stamp(Path(sys.argv[2]), int(sys.argv[3]))
    else:
        print(complete(Path(sys.argv[1])), end="")
