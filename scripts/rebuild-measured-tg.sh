#!/usr/bin/env bash
# Rebuild the tg binary that docs/evidence/harness-manifest.json says was
# measured, from the measured commit, so the release gate can check the
# binary instead of trusting the manifest's tg_sha256.
#
# usage: scripts/rebuild-measured-tg.sh OUT_DIR [MANIFEST]
#
# `make verify-harnesses` builds tg with the settings below. Builds with
# -trimpath and CGO_ENABLED=0 are reproducible across machines, so the same
# commit and toolchain give the same bytes. The manifest does not record the
# target platform, so every platform a maintainer may measure on is tried.
# OUT_DIR/tg is the build whose SHA-256 equals tg_sha256; when none does, it is
# the linux/amd64 build, and scripts/check-harness-evidence.py then fails.
set -euo pipefail

out=${1:?usage: rebuild-measured-tg.sh OUT_DIR [MANIFEST]}
manifest=${2:-docs/evidence/harness-manifest.json}
repo=$(git rev-parse --show-toplevel)

field() {
  python3 - "$manifest" "$1" <<'PY'
import json, sys
value = json.load(open(sys.argv[1])).get(sys.argv[2], "")
print(value if isinstance(value, str) else "")
PY
}
commit=$(field commit)
want=$(field tg_sha256)
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "rebuild-measured-tg: manifest commit '$commit' is not a full Git revision" >&2
  exit 1
fi

mkdir -p "$out"
src="$out/src"
rm -rf "$src"
# A clone, not a worktree: Go 1.26 stamps VCS data only when .git is a
# directory, and the gate checks the stamped revision.
git clone --quiet --shared --no-checkout "$repo" "$src"
git -C "$src" checkout --quiet --detach "$commit"
trap 'rm -rf "$src"' EXIT

toolchain=$(awk '/^toolchain /{print $2}' "$src/go.mod")
if [ -z "$toolchain" ]; then
  toolchain=go$(awk '/^go /{print $2}' "$src/go.mod")
fi

found=""
for target in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64 windows/arm64; do
  bin="$out/tg-${target%/*}-${target#*/}"
  (cd "$src" && CGO_ENABLED=0 GOFLAGS= GOEXPERIMENT= GOAMD64=v1 GOARM64=v8.0 \
    GOENV=off GOWORK=off GOTOOLCHAIN="$toolchain" GOOS="${target%/*}" GOARCH="${target#*/}" \
    go build -trimpath -o "$bin" ./cmd/tg)
  sum=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$bin")
  if [ "$sum" = "$want" ]; then
    found=$target
    cp "$bin" "$out/tg"
    break
  fi
done
if [ -z "$found" ]; then
  cp "$out/tg-linux-amd64" "$out/tg"
  echo "rebuild-measured-tg: no build of $commit with $toolchain matches tg_sha256 $want; measure with make verify-harnesses at a clean commit" >&2
else
  echo "rebuild-measured-tg: $found build of $commit with $toolchain matches tg_sha256"
fi
